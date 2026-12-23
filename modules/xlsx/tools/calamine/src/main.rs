// SPDX-License-Identifier: MIT

//! What calamine reads from a workbook, and how fast.
//!
//!     calamine-side dump FILE             the lines `xlsx-dump --compare` prints
//!     calamine-side DIR WORKLOAD[_range]  time of reading DIR/WORKLOAD.xlsx, for `tools/bench.zig`

use calamine::{Data, DataRef, Reader, SheetType, SheetVisible, Xlsx};
use std::io::{BufWriter, Cursor, Write};
use std::time::Instant;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("dump") if args.len() == 3 => {
            if let Err(e) = dump(&args[2]) {
                println!("fail\t{}", escape(&e.to_string()));
            }
        }
        Some(dir) if args.len() == 3 => bench(dir, &args[2]),
        _ => {
            eprintln!("usage: calamine-side dump FILE | DIR WORKLOAD[_range]");
            std::process::exit(2);
        }
    }
}

fn escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn name(row: u32, col: u32) -> String {
    let mut letters = Vec::new();
    let mut n = col + 1;
    while n != 0 {
        n -= 1;
        letters.push(b'A' + (n % 26) as u8);
        n /= 26;
    }
    letters.reverse();
    format!("{}{}", String::from_utf8(letters).unwrap(), row + 1)
}

fn dump(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    let mut book: Xlsx<_> = calamine::open_workbook(path)?;
    let sheets = book.sheets_metadata().to_vec();
    for (i, s) in sheets.iter().enumerate() {
        let visible = match s.visible {
            SheetVisible::Visible => "visible",
            SheetVisible::Hidden => "hidden",
            SheetVisible::VeryHidden => "very_hidden",
        };
        let kind = match s.typ {
            SheetType::WorkSheet => "worksheet",
            SheetType::DialogSheet => "dialog",
            SheetType::MacroSheet => "macro",
            SheetType::ChartSheet => "chart",
            SheetType::Vba => "vba",
        };
        writeln!(out, "sheet\t{i}\t{}\t{visible}\t{kind}", escape(&s.name))?;
        if s.typ != SheetType::WorkSheet {
            continue;
        }
        let range = match book.worksheet_range(&s.name) {
            Ok(r) => r,
            Err(e) => {
                writeln!(out, "fail\t{i}\t{}", escape(&e.to_string()))?;
                continue;
            }
        };
        let (r0, c0) = range.start().unwrap_or((0, 0));
        for (r, c, v) in range.used_cells() {
            let at = name(r0 + r as u32, c0 + c as u32);
            write!(out, "cell\t{i}\t{at}\t")?;
            match v {
                Data::Int(n) => writeln!(out, "n\t{:016x}", (*n as f64).to_bits())?,
                Data::Float(f) => writeln!(out, "n\t{:016x}", f.to_bits())?,
                Data::String(s) => writeln!(out, "s\t{}", escape(s))?,
                Data::Bool(b) => writeln!(out, "b\t{b}")?,
                Data::DateTime(d) if d.is_duration() => writeln!(out, "D\t{:016x}", d.as_f64().to_bits())?,
                Data::DateTime(d) => {
                    let (y, mo, da, h, mi, s, ms) = d.to_ymd_hms_milli();
                    writeln!(out, "d\t{:016x}\t{y:04}-{mo:02}-{da:02}T{h:02}:{mi:02}:{s:02}.{ms:03}", d.as_f64().to_bits())?
                }
                Data::DateTimeIso(s) | Data::DurationIso(s) => writeln!(out, "i\t{}", escape(s))?,
                Data::Error(e) => writeln!(out, "e\t{e}")?,
                Data::Empty => writeln!(out, "-")?,
            }
        }
        if let Ok(f) = book.worksheet_formula(&s.name) {
            let (r0, c0) = f.start().unwrap_or((0, 0));
            for (r, c, v) in f.used_cells() {
                writeln!(out, "formula\t{i}\t{}\t{}", name(r0 + r as u32, c0 + c as u32), escape(v))?;
            }
        }
        for d in book.merge_cells_by_sheet_name(&s.name)? {
            writeln!(out, "merged\t{i}\t{}:{}", name(d.start.0, d.start.1), name(d.end.0, d.end.1))?;
        }
        for l in book.hyperlinks_by_sheet_name(&s.name)? {
            writeln!(
                out,
                "link\t{i}\t{}:{}\t{}\t{}",
                name(l.range.start.0, l.range.start.1),
                name(l.range.end.0, l.range.end.1),
                escape(l.target.as_deref().unwrap_or("")),
                escape(l.location.as_deref().unwrap_or(""))
            )?;
        }
    }
    out.flush()?;
    Ok(())
}

/// What was read, so that both sides show they did the same: cells, bytes of
/// text, and the numbers' sum.
fn count_cells(bytes: &[u8]) -> u64 {
    let mut book: Xlsx<_> = Xlsx::new(Cursor::new(bytes)).unwrap();
    let first = book.sheet_names()[0].clone();
    let (mut count, mut sum) = (0u64, 0f64);
    let mut reader = book.worksheet_cells_reader(&first).unwrap();
    while let Some(c) = reader.next_cell().unwrap() {
        match c.get_value() {
            DataRef::Empty => continue,
            DataRef::Float(f) => sum += f,
            DataRef::Int(n) => sum += *n as f64,
            DataRef::DateTime(d) => sum += d.as_f64(),
            DataRef::String(s) => count += s.len() as u64,
            DataRef::SharedString(s) => count += s.len() as u64,
            _ => {}
        }
        count += 1;
    }
    count + sum as u64
}

fn count_range(bytes: &[u8]) -> u64 {
    let mut book: Xlsx<_> = Xlsx::new(Cursor::new(bytes)).unwrap();
    let first = book.sheet_names()[0].clone();
    let (mut count, mut sum) = (0u64, 0f64);
    for (_, _, v) in book.worksheet_range(&first).unwrap().used_cells() {
        match v {
            Data::Float(f) => sum += f,
            Data::Int(n) => sum += *n as f64,
            Data::DateTime(d) => sum += d.as_f64(),
            Data::String(s) => count += s.len() as u64,
            _ => {}
        }
        count += 1;
    }
    count + sum as u64
}

/// The file is in memory: this times the reading, not the disk. As
/// `benchkit.timeIt`: batches of over 100 ms, the best of five.
fn bench(dir: &str, name: &str) {
    eprintln!("calamine 0.40.0");
    let (book, once): (&str, fn(&[u8]) -> u64) = match name.strip_suffix("_range") {
        Some(b) => (b, count_range),
        None => (name, count_cells),
    };
    let bytes = std::fs::read(format!("{dir}/{book}.xlsx")).unwrap();
    let mut n = 1;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            std::hint::black_box(once(&bytes));
        }
        if t.elapsed().as_millis() > 100 {
            break;
        }
        n *= 2;
    }
    let (mut best, mut count) = (f64::INFINITY, 0);
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..n {
            count = std::hint::black_box(once(&bytes));
        }
        best = best.min(t.elapsed().as_nanos() as f64 / n as f64);
    }
    println!("{name}\t{best}\t{count}");
}
