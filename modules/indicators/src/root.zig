// SPDX-License-Identifier: MIT
//! indicators: technical-analysis indicators over plain slices, with TA-Lib
//! 0.8.3 as the reference (formulas ported from its BSD-3 C source, see NOTICE).
//!
//! Seed set (wave I2): SMA, EMA, WMA, MA, MACD, MACDEXT, MACDFIX, RSI, BBANDS,
//! TRANGE, ATR, NATR, STOCH, STOCHF, MAX, MIN, SUM. Wave I3 (overlap studies):
//! DEMA, TEMA, T3, TRIMA, KAMA, MIDPOINT, MIDPRICE, SAR, SAREXT, MAVP, ACCBANDS,
//! ALMA, CKSP, DONCHIAN, FRAMA, HMA, ICHIMOKU, KC, MCGD, RMA, SUPERTREND,
//! SWAK_BUTTER, SWAK_GAUSS, VIDYA, VWMA, ZIGZAG, ZLEMA; every `MaType`
//! (MAMA with the cycle wave) works in MA, MACDEXT, BBANDS, STOCH and STOCHF. Wave I3 (cycle): HT_DCPERIOD,
//! HT_DCPHASE, HT_PHASOR, HT_SINE, HT_TRENDLINE, HT_TRENDMODE, MAMA (so `MaType.mama`
//! works everywhere), SWAK_BP, SWAK_HP, SWAK_2PHP and the 15 math transforms ACOS ...
//! TANH. Wave I3 (volume, volatility,
//! price transform, statistic, math operators): 50 more functions, see SPEC.md. Wave I3
//! (momentum): 57 more (ADX, AROON, MOM, ROC, CCI, MFI, APO, PPO, KST, KDJ, STOCHRSI, CRSI,
//! STC, SQZMOM, ...). The 61 candlestick patterns (`candles`: CDL2CROWS ... CDLXSIDEGAP3METHODS,
//! `[]i32` output, settings per call) complete all 237 of TA-Lib 0.8.3's functions.
//!
//! ```zig
//! const ind = @import("indicators");
//! const lb = try ind.ema(f64, closes, out, .{ .period = 12 }); // out.len == closes.len
//! // out[0..lb] is NaN; lb == try ind.emaLookback(.{ .period = 12 })
//! var s = try ind.EmaStream(f64).init(.{ .period = 12 }); // streaming: same numbers, bit for bit
//! if (s.update(price)) |v| use(v);
//! ```
//!
//! Every batch function is generic over `T` (f32 or f64, the math is f64), takes
//! one output slice per output with `out.len == in.len`, fills the lead with
//! NaN and returns the lookback. Every function has a `<name>Lookback(params)`
//! and a streaming type `<Name>Stream(T)` (`init`, `update`, `peek`, `value`).
//! Streaming types that need history take a caller buffer (`bufLen`); the
//! recursive ones are plain values and copy by value. Parameters outside
//! TA-Lib's ranges are `error.BadParam` (`error.Unsupported` is kept for a
//! future moving-average type; every `MaType` is built now). Nothing panics.

const std = @import("std");
const core = @import("core.zig");
const smooth = @import("smooth.zig");
const window = @import("window.zig");
const rsi_ = @import("rsi.zig");
const range = @import("range.zig");
const macd_ = @import("macd.zig");
const bands = @import("bands.zig");
const stoch_ = @import("stoch.zig");
const mavg = @import("mavg.zig");
const overlap = @import("overlap.zig");
const trend_ = @import("trend.zig");
const channels = @import("channels.zig");
const hist = @import("hist.zig");
// BEGIN cycle imports
const cycle_ = @import("cycle.zig");
const mathtx_ = @import("mathtx.zig");
// END cycle imports
// BEGIN candles imports
const candles_ = @import("candles.zig");
// END candles imports
// BEGIN vs imports
const volume_ = @import("volume.zig");
const volatility_ = @import("volatility.zig");
const pricetx_ = @import("pricetx.zig");
const statistic_ = @import("statistic.zig");
const mathops_ = @import("mathops.zig");
// END vs imports
// BEGIN extra imports
const extra_util_ = @import("extra_util.zig");
const extra_stats_ = @import("extra_stats.zig");
const extra_ma_ = @import("extra_ma.zig");
const extra_osc_ = @import("extra_osc.zig");
const catalog_ = @import("catalog.zig");
const validate_ = @import("validate.zig");
// END extra imports
const mom_comp2 = @import("mom_comp2.zig");
const mom_comp = @import("mom_comp.zig");
const mom_cg = @import("mom_cg.zig");
const mom_wilder = @import("mom_wilder.zig");
const mom_simple = @import("mom_simple.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Technical-analysis indicators (TA-Lib parity): moving averages (SMA to T3, KAMA, HMA, ALMA), MACD, RSI, Bollinger / Keltner / Donchian bands, ATR, stochastic, SAR, Supertrend, Ichimoku, rolling max/min/sum, plus 50 volume, volatility, price-transform, statistic and math-operator functions (OBV, VWAP, CMF, KVO, BBW, LINEARREG, MEDIAN, ...), the Hilbert-transform cycle indicators with MAMA (HT_DCPERIOD, HT_SINE, HT_TRENDLINE, ...), three Swiss-Army-Knife filters, the 15 math transforms (SIN, LN, SQRT, ...), 57 momentum functions (ADX, AROON, ROC, CCI, MFI, TRIX, APO / PPO, KST, KDJ, STOCHRSI, ...) and the 61 candlestick patterns (CDLDOJI, CDLENGULFING, CDLHIKKAKE, ... with TA-Lib's candle settings as a per-call parameter); all 237 of TA-Lib 0.8.3's functions, 37 more from the competitor survey (ZSCORE, SKEW, HILO, CHANDELIER, RVGI, HWC, CROSSOVER, ...), a function table (`catalog`), stream `reset()` and an opt-in strict input layer (`validate`).",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "TA-Lib C 0.8.3",
    .deps = .{},
};

// shared types
pub const Error = core.Error;
pub const Nan = core.Nan;
pub const Seed = core.Seed;
pub const Unstable = core.Unstable;
pub const MaType = core.MaType;
pub const Bar = core.Bar;

// moving averages
pub const SmaParams = smooth.SmaParams;
pub const sma = smooth.sma;
pub const smaLookback = smooth.smaLookback;
pub const SmaStream = smooth.SmaStream;
pub const EmaParams = smooth.EmaParams;
pub const ema = smooth.ema;
pub const emaLookback = smooth.emaLookback;
pub const EmaStream = smooth.EmaStream;
pub const WmaParams = smooth.WmaParams;
pub const wma = smooth.wma;
pub const wmaLookback = smooth.wmaLookback;
pub const WmaStream = smooth.WmaStream;
pub const MaParams = smooth.MaParams;
pub const ma = smooth.ma;
pub const maLookback = smooth.maLookback;
pub const MaStream = smooth.MaStream;

// rolling window
pub const WindowParams = window.WindowParams;
pub const sum = window.sum;
pub const sumLookback = window.sumLookback;
pub const SumStream = window.SumStream;
pub const max = window.max;
pub const maxLookback = window.maxLookback;
pub const MaxStream = window.MaxStream;
pub const min = window.min;
pub const minLookback = window.minLookback;
pub const MinStream = window.MinStream;

// momentum
pub const RsiParams = rsi_.RsiParams;
pub const rsi = rsi_.rsi;
pub const rsiLookback = rsi_.rsiLookback;
pub const RsiStream = rsi_.RsiStream;

pub const MacdOut = macd_.MacdOut;
pub const MacdParams = macd_.MacdParams;
pub const macd = macd_.macd;
pub const macdLookback = macd_.macdLookback;
pub const MacdStream = macd_.MacdStream;
pub const MacdextParams = macd_.MacdextParams;
pub const macdext = macd_.macdext;
pub const macdextLookback = macd_.macdextLookback;
pub const MacdextStream = macd_.MacdextStream;
pub const MacdfixParams = macd_.MacdfixParams;
pub const macdfix = macd_.macdfix;
pub const macdfixLookback = macd_.macdfixLookback;
pub const MacdfixStream = macd_.MacdfixStream;

pub const StochOut = stoch_.StochOut;
pub const StochParams = stoch_.StochParams;
pub const stoch = stoch_.stoch;
pub const stochLookback = stoch_.stochLookback;
pub const StochStream = stoch_.StochStream;
pub const StochfParams = stoch_.StochfParams;
pub const stochf = stoch_.stochf;
pub const stochfLookback = stoch_.stochfLookback;
pub const StochfStream = stoch_.StochfStream;

// volatility and bands
pub const trange = range.trange;
pub const trangeLookback = range.trangeLookback;
pub const TrangeStream = range.TrangeStream;
pub const AtrParams = range.AtrParams;
pub const atr = range.atr;
pub const atrLookback = range.atrLookback;
pub const AtrStream = range.AtrStream;
pub const NatrParams = range.NatrParams;
pub const natr = range.natr;
pub const natrLookback = range.natrLookback;
pub const NatrStream = range.NatrStream;
pub const BbandsOut = bands.BbandsOut;
pub const BbandsParams = bands.BbandsParams;
pub const bbands = bands.bbands;
pub const bbandsLookback = bands.bbandsLookback;
pub const BbandsStream = bands.BbandsStream;

// moving averages, wave I3 (also dispatched by `ma` / every `MaType` slot)
pub const DemaParams = mavg.DemaParams;
pub const dema = mavg.dema;
pub const demaLookback = mavg.demaLookback;
pub const DemaStream = mavg.DemaStream;
pub const TemaParams = mavg.TemaParams;
pub const tema = mavg.tema;
pub const temaLookback = mavg.temaLookback;
pub const TemaStream = mavg.TemaStream;
pub const T3Params = mavg.T3Params;
pub const t3 = mavg.t3;
pub const t3Lookback = mavg.t3Lookback;
pub const T3Stream = mavg.T3Stream;
pub const TrimaParams = mavg.TrimaParams;
pub const trima = mavg.trima;
pub const trimaLookback = mavg.trimaLookback;
pub const TrimaStream = mavg.TrimaStream;
pub const KamaParams = mavg.KamaParams;
pub const kama = mavg.kama;
pub const kamaLookback = mavg.kamaLookback;
pub const KamaStream = mavg.KamaStream;
pub const ZlemaParams = mavg.ZlemaParams;
pub const zlema = mavg.zlema;
pub const zlemaLookback = mavg.zlemaLookback;
pub const ZlemaStream = mavg.ZlemaStream;
pub const RmaParams = mavg.RmaParams;
pub const rma = mavg.rma;
pub const rmaLookback = mavg.rmaLookback;
pub const RmaStream = mavg.RmaStream;
pub const VidyaParams = mavg.VidyaParams;
pub const vidya = mavg.vidya;
pub const vidyaLookback = mavg.vidyaLookback;
pub const VidyaStream = mavg.VidyaStream;
pub const HmaParams = mavg.HmaParams;
pub const hma = mavg.hma;
pub const hmaLookback = mavg.hmaLookback;
pub const HmaStream = mavg.HmaStream;
pub const AlmaParams = mavg.AlmaParams;
pub const alma = mavg.alma;
pub const almaLookback = mavg.almaLookback;
pub const AlmaStream = mavg.AlmaStream;
pub const McgdParams = mavg.McgdParams;
pub const mcgd = mavg.mcgd;
pub const mcgdLookback = mavg.mcgdLookback;
pub const McgdStream = mavg.McgdStream;
pub const SwakParams = mavg.SwakParams;
pub const swakButter = mavg.swakButter;
pub const swakButterLookback = mavg.swakButterLookback;
pub const SwakButterStream = mavg.SwakButterStream;
pub const swakGauss = mavg.swakGauss;
pub const swakGaussLookback = mavg.swakGaussLookback;
pub const SwakGaussStream = mavg.SwakGaussStream;

// overlap studies, wave I3
pub const MidParams = overlap.MidParams;
pub const midpoint = overlap.midpoint;
pub const midpointLookback = overlap.midpointLookback;
pub const MidpointStream = overlap.MidpointStream;
pub const midprice = overlap.midprice;
pub const midpriceLookback = overlap.midpriceLookback;
pub const MidpriceStream = overlap.MidpriceStream;
pub const FramaParams = overlap.FramaParams;
pub const frama = overlap.frama;
pub const framaLookback = overlap.framaLookback;
pub const FramaStream = overlap.FramaStream;
pub const VwmaParams = overlap.VwmaParams;
pub const vwma = overlap.vwma;
pub const vwmaLookback = overlap.vwmaLookback;
pub const VwmaStream = overlap.VwmaStream;
pub const MavpParams = overlap.MavpParams;
pub const mavp = overlap.mavp;
pub const mavpLookback = overlap.mavpLookback;
pub const MavpIn = overlap.MavpIn;
pub const MavpStream = overlap.MavpStream;

pub const SarParams = trend_.SarParams;
pub const sar = trend_.sar;
pub const sarLookback = trend_.sarLookback;
pub const SarStream = trend_.SarStream;
pub const SarextParams = trend_.SarextParams;
pub const sarext = trend_.sarext;
pub const sarextLookback = trend_.sarextLookback;
pub const SarextStream = trend_.SarextStream;
pub const SupertrendParams = trend_.SupertrendParams;
pub const SupertrendOut = trend_.SupertrendOut;
pub const supertrend = trend_.supertrend;
pub const supertrendLookback = trend_.supertrendLookback;
pub const SupertrendStream = trend_.SupertrendStream;
pub const CkspParams = trend_.CkspParams;
pub const CkspOut = trend_.CkspOut;
pub const cksp = trend_.cksp;
pub const ckspLookback = trend_.ckspLookback;
pub const CkspStream = trend_.CkspStream;
pub const ZigzagParams = trend_.ZigzagParams;
pub const ZigzagOut = trend_.ZigzagOut;
pub const zigzag = trend_.zigzag;
pub const zigzagLookback = trend_.zigzagLookback;
pub const ZigzagStream = trend_.ZigzagStream;

pub const AccbandsParams = channels.AccbandsParams;
pub const accbands = channels.accbands;
pub const accbandsLookback = channels.accbandsLookback;
pub const AccbandsStream = channels.AccbandsStream;
pub const DonchianParams = channels.DonchianParams;
pub const donchian = channels.donchian;
pub const donchianLookback = channels.donchianLookback;
pub const DonchianStream = channels.DonchianStream;
pub const KcParams = channels.KcParams;
pub const kc = channels.kc;
pub const kcLookback = channels.kcLookback;
pub const KcStream = channels.KcStream;
pub const IchimokuParams = channels.IchimokuParams;
pub const IchimokuOut = channels.IchimokuOut;
pub const ichimoku = channels.ichimoku;
pub const ichimokuLookback = channels.ichimokuLookback;
pub const IchimokuStream = channels.IchimokuStream;
// BEGIN cycle exports

// cycle: Hilbert-transform family, MAMA, Swiss Army Knife rows
pub const HtParams = cycle_.HtParams;
pub const PhasorOut = cycle_.PhasorOut;
pub const SineOut = cycle_.SineOut;
pub const htDcperiodLookback = cycle_.htDcperiodLookback;
pub const htDcperiod = cycle_.htDcperiod;
pub const HtDcperiodStream = cycle_.HtDcperiodStream;
pub const htDcphaseLookback = cycle_.htDcphaseLookback;
pub const htDcphase = cycle_.htDcphase;
pub const HtDcphaseStream = cycle_.HtDcphaseStream;
pub const htPhasorLookback = cycle_.htPhasorLookback;
pub const htPhasor = cycle_.htPhasor;
pub const HtPhasorStream = cycle_.HtPhasorStream;
pub const htSineLookback = cycle_.htSineLookback;
pub const htSine = cycle_.htSine;
pub const HtSineStream = cycle_.HtSineStream;
pub const htTrendlineLookback = cycle_.htTrendlineLookback;
pub const htTrendline = cycle_.htTrendline;
pub const HtTrendlineStream = cycle_.HtTrendlineStream;
pub const htTrendmodeLookback = cycle_.htTrendmodeLookback;
pub const htTrendmode = cycle_.htTrendmode;
pub const HtTrendmodeStream = cycle_.HtTrendmodeStream;
pub const MamaParams = cycle_.MamaParams;
pub const MamaOut = cycle_.MamaOut;
pub const mamaLookback = cycle_.mamaLookback;
pub const mama = cycle_.mama;
pub const MamaStream = cycle_.MamaStream;
pub const SwakBpParams = cycle_.SwakBpParams;
pub const swakBpLookback = cycle_.swakBpLookback;
pub const swakBp = cycle_.swakBp;
pub const SwakBpStream = cycle_.SwakBpStream;
pub const SwakHpParams = cycle_.SwakHpParams;
pub const swakHpLookback = cycle_.swakHpLookback;
pub const swakHp = cycle_.swakHp;
pub const SwakHpStream = cycle_.SwakHpStream;
pub const Swak2phpParams = cycle_.Swak2phpParams;
pub const swak2phpLookback = cycle_.swak2phpLookback;
pub const swak2php = cycle_.swak2php;
pub const Swak2phpStream = cycle_.Swak2phpStream;

// math transforms (lookback 0, no parameters)
pub const acosLookback = mathtx_.acosLookback;
pub const acos = mathtx_.acos;
pub const AcosStream = mathtx_.AcosStream;
pub const asinLookback = mathtx_.asinLookback;
pub const asin = mathtx_.asin;
pub const AsinStream = mathtx_.AsinStream;
pub const atanLookback = mathtx_.atanLookback;
pub const atan = mathtx_.atan;
pub const AtanStream = mathtx_.AtanStream;
pub const ceilLookback = mathtx_.ceilLookback;
pub const ceil = mathtx_.ceil;
pub const CeilStream = mathtx_.CeilStream;
pub const cosLookback = mathtx_.cosLookback;
pub const cos = mathtx_.cos;
pub const CosStream = mathtx_.CosStream;
pub const coshLookback = mathtx_.coshLookback;
pub const cosh = mathtx_.cosh;
pub const CoshStream = mathtx_.CoshStream;
pub const expLookback = mathtx_.expLookback;
pub const exp = mathtx_.exp;
pub const ExpStream = mathtx_.ExpStream;
pub const floorLookback = mathtx_.floorLookback;
pub const floor = mathtx_.floor;
pub const FloorStream = mathtx_.FloorStream;
pub const lnLookback = mathtx_.lnLookback;
pub const ln = mathtx_.ln;
pub const LnStream = mathtx_.LnStream;
pub const log10Lookback = mathtx_.log10Lookback;
pub const log10 = mathtx_.log10;
pub const Log10Stream = mathtx_.Log10Stream;
pub const sinLookback = mathtx_.sinLookback;
pub const sin = mathtx_.sin;
pub const SinStream = mathtx_.SinStream;
pub const sinhLookback = mathtx_.sinhLookback;
pub const sinh = mathtx_.sinh;
pub const SinhStream = mathtx_.SinhStream;
pub const sqrtLookback = mathtx_.sqrtLookback;
pub const sqrt = mathtx_.sqrt;
pub const SqrtStream = mathtx_.SqrtStream;
pub const tanLookback = mathtx_.tanLookback;
pub const tan = mathtx_.tan;
pub const TanStream = mathtx_.TanStream;
pub const tanhLookback = mathtx_.tanhLookback;
pub const tanh = mathtx_.tanh;
pub const TanhStream = mathtx_.TanhStream;
// END cycle exports
// BEGIN vs exports

// volume (volume / volatility / price transform / statistic / math operator waves)
pub const adLookback = volume_.adLookback;
pub const ad = volume_.ad;
pub const AdStream = volume_.AdStream;
pub const AdoscParams = volume_.AdoscParams;
pub const adoscLookback = volume_.adoscLookback;
pub const adosc = volume_.adosc;
pub const AdoscStream = volume_.AdoscStream;
pub const CmfParams = volume_.CmfParams;
pub const cmfLookback = volume_.cmfLookback;
pub const cmf = volume_.cmf;
pub const CmfStream = volume_.CmfStream;
pub const EfiParams = volume_.EfiParams;
pub const efiLookback = volume_.efiLookback;
pub const efi = volume_.efi;
pub const EfiStream = volume_.EfiStream;
pub const EmvParams = volume_.EmvParams;
pub const emvLookback = volume_.emvLookback;
pub const emv = volume_.emv;
pub const EmvStream = volume_.EmvStream;
pub const KvoParams = volume_.KvoParams;
pub const KvoOut = volume_.KvoOut;
pub const kvoLookback = volume_.kvoLookback;
pub const kvo = volume_.kvo;
pub const KvoStream = volume_.KvoStream;
pub const marketfiLookback = volume_.marketfiLookback;
pub const marketfi = volume_.marketfi;
pub const MarketfiStream = volume_.MarketfiStream;
pub const nviLookback = volume_.nviLookback;
pub const nvi = volume_.nvi;
pub const NviStream = volume_.NviStream;
pub const pviLookback = volume_.pviLookback;
pub const pvi = volume_.pvi;
pub const PviStream = volume_.PviStream;
pub const obvLookback = volume_.obvLookback;
pub const obv = volume_.obv;
pub const ObvStream = volume_.ObvStream;
pub const pvtLookback = volume_.pvtLookback;
pub const pvt = volume_.pvt;
pub const PvtStream = volume_.PvtStream;
pub const vwapLookback = volume_.vwapLookback;
pub const vwap = volume_.vwap;
pub const VwapStream = volume_.VwapStream;
pub const RvolParams = volume_.RvolParams;
pub const rvolLookback = volume_.rvolLookback;
pub const rvol = volume_.rvol;
pub const RvolStream = volume_.RvolStream;
pub const PvoParams = volume_.PvoParams;
pub const pvoLookback = volume_.pvoLookback;
pub const pvo = volume_.pvo;
pub const PvoStream = volume_.PvoStream;

// volatility (volume / volatility / price transform / statistic / math operator waves)
pub const AdrParams = volatility_.AdrParams;
pub const adrLookback = volatility_.adrLookback;
pub const adr = volatility_.adr;
pub const AdrStream = volatility_.AdrStream;
pub const BbwParams = volatility_.BbwParams;
pub const PercentbParams = volatility_.PercentbParams;
pub const bbwLookback = volatility_.bbwLookback;
pub const bbw = volatility_.bbw;
pub const BbwStream = volatility_.BbwStream;
pub const percentbLookback = volatility_.percentbLookback;
pub const percentb = volatility_.percentb;
pub const PercentbStream = volatility_.PercentbStream;
pub const CviParams = volatility_.CviParams;
pub const cviLookback = volatility_.cviLookback;
pub const cvi = volatility_.cvi;
pub const CviStream = volatility_.CviStream;
pub const MassiParams = volatility_.MassiParams;
pub const massiLookback = volatility_.massiLookback;
pub const massi = volatility_.massi;
pub const MassiStream = volatility_.MassiStream;
pub const RogersSatchellParams = volatility_.RogersSatchellParams;
pub const rogerssatchellLookback = volatility_.rogerssatchellLookback;
pub const rogerssatchell = volatility_.rogerssatchell;
pub const RogersSatchellStream = volatility_.RogersSatchellStream;
pub const RviParams = volatility_.RviParams;
pub const rviLookback = volatility_.rviLookback;
pub const rvi = volatility_.rvi;
pub const RviStream = volatility_.RviStream;
pub const rvirLookback = volatility_.rvirLookback;
pub const rvir = volatility_.rvir;
pub const RvirStream = volatility_.RvirStream;

// pricetx (volume / volatility / price transform / statistic / math operator waves)
pub const AvgdevParams = pricetx_.AvgdevParams;
pub const avgdevLookback = pricetx_.avgdevLookback;
pub const avgdev = pricetx_.avgdev;
pub const AvgdevStream = pricetx_.AvgdevStream;
pub const avgpriceLookback = pricetx_.avgpriceLookback;
pub const avgprice = pricetx_.avgprice;
pub const AvgpriceStream = pricetx_.AvgpriceStream;
pub const medpriceLookback = pricetx_.medpriceLookback;
pub const medprice = pricetx_.medprice;
pub const MedpriceStream = pricetx_.MedpriceStream;
pub const typpriceLookback = pricetx_.typpriceLookback;
pub const typprice = pricetx_.typprice;
pub const TyppriceStream = pricetx_.TyppriceStream;
pub const wclpriceLookback = pricetx_.wclpriceLookback;
pub const wclprice = pricetx_.wclprice;
pub const WclpriceStream = pricetx_.WclpriceStream;
pub const HaParams = pricetx_.HaParams;
pub const HaOut = pricetx_.HaOut;
pub const haLookback = pricetx_.haLookback;
pub const ha = pricetx_.ha;
pub const HaStream = pricetx_.HaStream;

// statistic (volume / volatility / price transform / statistic / math operator waves)
pub const VarianceParams = statistic_.VarianceParams;
pub const StddevParams = statistic_.StddevParams;
pub const varianceLookback = statistic_.varianceLookback;
pub const variance = statistic_.variance;
pub const VarianceStream = statistic_.VarianceStream;
pub const stddevLookback = statistic_.stddevLookback;
pub const stddev = statistic_.stddev;
pub const StddevStream = statistic_.StddevStream;
pub const LinearregParams = statistic_.LinearregParams;
pub const LrMode = statistic_.LrMode;
pub const linearregLookback = statistic_.linearregLookback;
pub const linearreg = statistic_.linearreg;
pub const LinearregStream = statistic_.LinearregStream;
pub const linearregSlopeLookback = statistic_.linearregSlopeLookback;
pub const linearregSlope = statistic_.linearregSlope;
pub const LinearregSlopeStream = statistic_.LinearregSlopeStream;
pub const linearregAngleLookback = statistic_.linearregAngleLookback;
pub const linearregAngle = statistic_.linearregAngle;
pub const LinearregAngleStream = statistic_.LinearregAngleStream;
pub const linearregInterceptLookback = statistic_.linearregInterceptLookback;
pub const linearregIntercept = statistic_.linearregIntercept;
pub const LinearregInterceptStream = statistic_.LinearregInterceptStream;
pub const tsfLookback = statistic_.tsfLookback;
pub const tsf = statistic_.tsf;
pub const TsfStream = statistic_.TsfStream;
pub const PercentrankParams = statistic_.PercentrankParams;
pub const percentrankLookback = statistic_.percentrankLookback;
pub const percentrank = statistic_.percentrank;
pub const PercentrankStream = statistic_.PercentrankStream;
pub const KurtosisParams = statistic_.KurtosisParams;
pub const kurtosisLookback = statistic_.kurtosisLookback;
pub const kurtosis = statistic_.kurtosis;
pub const KurtosisStream = statistic_.KurtosisStream;
pub const CorrelParams = statistic_.CorrelParams;
pub const correlLookback = statistic_.correlLookback;
pub const correl = statistic_.correl;
pub const CorrelStream = statistic_.CorrelStream;
pub const BetaParams = statistic_.BetaParams;
pub const betaLookback = statistic_.betaLookback;
pub const beta = statistic_.beta;
pub const BetaStream = statistic_.BetaStream;
pub const MedianParams = statistic_.MedianParams;
pub const medianLookback = statistic_.medianLookback;
pub const median = statistic_.median;
pub const MedianStream = statistic_.MedianStream;
pub const PercentileParams = statistic_.PercentileParams;
pub const percentileLookback = statistic_.percentileLookback;
pub const percentile = statistic_.percentile;
pub const PercentileStream = statistic_.PercentileStream;

// mathops (volume / volatility / price transform / statistic / math operator waves)
pub const no_index = mathops_.no_index;
pub const addLookback = mathops_.addLookback;
pub const add = mathops_.add;
pub const AddStream = mathops_.AddStream;
pub const subLookback = mathops_.subLookback;
pub const sub = mathops_.sub;
pub const SubStream = mathops_.SubStream;
pub const multLookback = mathops_.multLookback;
pub const mult = mathops_.mult;
pub const MultStream = mathops_.MultStream;
pub const divLookback = mathops_.divLookback;
pub const div = mathops_.div;
pub const DivStream = mathops_.DivStream;
pub const cumsumLookback = mathops_.cumsumLookback;
pub const cumsum = mathops_.cumsum;
pub const CumsumStream = mathops_.CumsumStream;
pub const MinmaxParams = mathops_.MinmaxParams;
pub const MaxindexParams = mathops_.MaxindexParams;
pub const MinindexParams = mathops_.MinindexParams;
pub const MinmaxindexParams = mathops_.MinmaxindexParams;
pub const MinmaxOut = mathops_.MinmaxOut;
pub const minmaxLookback = mathops_.minmaxLookback;
pub const minmax = mathops_.minmax;
pub const MinmaxStream = mathops_.MinmaxStream;
pub const maxindexLookback = mathops_.maxindexLookback;
pub const maxindex = mathops_.maxindex;
pub const MaxindexStream = mathops_.MaxindexStream;
pub const minindexLookback = mathops_.minindexLookback;
pub const minindex = mathops_.minindex;
pub const MinindexStream = mathops_.MinindexStream;
pub const MinmaxindexOut = mathops_.MinmaxindexOut;
pub const minmaxindexLookback = mathops_.minmaxindexLookback;
pub const minmaxindex = mathops_.minmaxindex;
pub const MinmaxindexStream = mathops_.MinmaxindexStream;
// END vs exports
// BEGIN momentum exports (generated from the mom_*.zig files)
pub const WilderParams = mom_wilder.WilderParams;
pub const adxLookback = mom_wilder.adxLookback;
pub const AdxStream = mom_wilder.AdxStream;
pub const dxLookback = mom_wilder.dxLookback;
pub const DxStream = mom_wilder.DxStream;
pub const adxrLookback = mom_wilder.adxrLookback;
pub const AdxrStream = mom_wilder.AdxrStream;
pub const minusDmLookback = mom_wilder.minusDmLookback;
pub const MinusDmStream = mom_wilder.MinusDmStream;
pub const plusDmLookback = mom_wilder.plusDmLookback;
pub const PlusDmStream = mom_wilder.PlusDmStream;
pub const minusDiLookback = mom_wilder.minusDiLookback;
pub const MinusDiStream = mom_wilder.MinusDiStream;
pub const plusDiLookback = mom_wilder.plusDiLookback;
pub const PlusDiStream = mom_wilder.PlusDiStream;
pub const AroonParams = mom_wilder.AroonParams;
pub const aroonLookback = mom_wilder.aroonLookback;
pub const AroonStream = mom_wilder.AroonStream;
pub const aroonoscLookback = mom_wilder.aroonoscLookback;
pub const AroonoscStream = mom_wilder.AroonoscStream;
pub const adx = mom_wilder.adx;
pub const dx = mom_wilder.dx;
pub const adxr = mom_wilder.adxr;
pub const minusDm = mom_wilder.minusDm;
pub const plusDm = mom_wilder.plusDm;
pub const minusDi = mom_wilder.minusDi;
pub const plusDi = mom_wilder.plusDi;
pub const aroon = mom_wilder.aroon;
pub const aroonosc = mom_wilder.aroonosc;
pub const MomParams = mom_simple.MomParams;
pub const momLookback = mom_simple.momLookback;
pub const MomStream = mom_simple.MomStream;
pub const rocLookback = mom_simple.rocLookback;
pub const RocStream = mom_simple.RocStream;
pub const rocpLookback = mom_simple.rocpLookback;
pub const RocpStream = mom_simple.RocpStream;
pub const rocrLookback = mom_simple.rocrLookback;
pub const RocrStream = mom_simple.RocrStream;
pub const rocr100Lookback = mom_simple.rocr100Lookback;
pub const Rocr100Stream = mom_simple.Rocr100Stream;
pub const bopLookback = mom_simple.bopLookback;
pub const BopStream = mom_simple.BopStream;
pub const ibsLookback = mom_simple.ibsLookback;
pub const IbsStream = mom_simple.IbsStream;
pub const wadLookback = mom_simple.wadLookback;
pub const WadStream = mom_simple.WadStream;
pub const SwingParams = mom_simple.SwingParams;
pub const asiLookback = mom_simple.asiLookback;
pub const AsiStream = mom_simple.AsiStream;
pub const siLookback = mom_simple.siLookback;
pub const SiStream = mom_simple.SiStream;
pub const QstickParams = mom_simple.QstickParams;
pub const qstickLookback = mom_simple.qstickLookback;
pub const QstickStream = mom_simple.QstickStream;
pub const ImiParams = mom_simple.ImiParams;
pub const imiLookback = mom_simple.imiLookback;
pub const ImiStream = mom_simple.ImiStream;
pub const AoParams = mom_simple.AoParams;
pub const aoLookback = mom_simple.aoLookback;
pub const AoStream = mom_simple.AoStream;
pub const AcParams = mom_simple.AcParams;
pub const acLookback = mom_simple.acLookback;
pub const AcStream = mom_simple.AcStream;
pub const DpoParams = mom_simple.DpoParams;
pub const dpoLookback = mom_simple.dpoLookback;
pub const DpoStream = mom_simple.DpoStream;
pub const ErParams = mom_simple.ErParams;
pub const erLookback = mom_simple.erLookback;
pub const ErStream = mom_simple.ErStream;
pub const FoscParams = mom_simple.FoscParams;
pub const foscLookback = mom_simple.foscLookback;
pub const FoscStream = mom_simple.FoscStream;
pub const CtiParams = mom_simple.CtiParams;
pub const ctiLookback = mom_simple.ctiLookback;
pub const CtiStream = mom_simple.CtiStream;
pub const VhfParams = mom_simple.VhfParams;
pub const vhfLookback = mom_simple.vhfLookback;
pub const VhfStream = mom_simple.VhfStream;
pub const WillrParams = mom_simple.WillrParams;
pub const willrLookback = mom_simple.willrLookback;
pub const WillrStream = mom_simple.WillrStream;
pub const FractalParams = mom_simple.FractalParams;
pub const fractalLookback = mom_simple.fractalLookback;
pub const FractalStream = mom_simple.FractalStream;
pub const CciParams = mom_simple.CciParams;
pub const cciLookback = mom_simple.cciLookback;
pub const CciStream = mom_simple.CciStream;
pub const ChopParams = mom_simple.ChopParams;
pub const chopLookback = mom_simple.chopLookback;
pub const ChopStream = mom_simple.ChopStream;
pub const choptrLookback = mom_simple.choptrLookback;
pub const ChoptrStream = mom_simple.ChoptrStream;
pub const VortexParams = mom_simple.VortexParams;
pub const vortexLookback = mom_simple.vortexLookback;
pub const VortexStream = mom_simple.VortexStream;
pub const MfiParams = mom_simple.MfiParams;
pub const mfiLookback = mom_simple.mfiLookback;
pub const MfiStream = mom_simple.MfiStream;
pub const UltoscParams = mom_simple.UltoscParams;
pub const ultoscLookback = mom_simple.ultoscLookback;
pub const UltoscStream = mom_simple.UltoscStream;
pub const CmoParams = mom_simple.CmoParams;
pub const cmoLookback = mom_simple.cmoLookback;
pub const CmoStream = mom_simple.CmoStream;
pub const CmouParams = mom_simple.CmouParams;
pub const cmouLookback = mom_simple.cmouLookback;
pub const CmouStream = mom_simple.CmouStream;
pub const mom = mom_simple.mom;
pub const roc = mom_simple.roc;
pub const rocp = mom_simple.rocp;
pub const rocr = mom_simple.rocr;
pub const rocr100 = mom_simple.rocr100;
pub const bop = mom_simple.bop;
pub const ibs = mom_simple.ibs;
pub const wad = mom_simple.wad;
pub const asi = mom_simple.asi;
pub const si = mom_simple.si;
pub const qstick = mom_simple.qstick;
pub const imi = mom_simple.imi;
pub const ao = mom_simple.ao;
pub const ac = mom_simple.ac;
pub const dpo = mom_simple.dpo;
pub const er = mom_simple.er;
pub const fosc = mom_simple.fosc;
pub const cti = mom_simple.cti;
pub const vhf = mom_simple.vhf;
pub const willr = mom_simple.willr;
pub const fractal = mom_simple.fractal;
pub const cci = mom_simple.cci;
pub const chop = mom_simple.chop;
pub const choptr = mom_simple.choptr;
pub const vortex = mom_simple.vortex;
pub const mfi = mom_simple.mfi;
pub const ultosc = mom_simple.ultosc;
pub const cmo = mom_simple.cmo;
pub const cmou = mom_simple.cmou;
pub const CgParams = mom_cg.CgParams;
pub const cgLookback = mom_cg.cgLookback;
pub const CgStream = mom_cg.CgStream;
pub const cg = mom_cg.cg;
pub const TrixParams = mom_comp.TrixParams;
pub const trixLookback = mom_comp.trixLookback;
pub const TrixStream = mom_comp.TrixStream;
pub const ApoParams = mom_comp.ApoParams;
pub const PpoParams = mom_comp.PpoParams;
pub const apoLookback = mom_comp.apoLookback;
pub const ApoStream = mom_comp.ApoStream;
pub const ppoLookback = mom_comp.ppoLookback;
pub const PpoStream = mom_comp.PpoStream;
pub const CoppockParams = mom_comp.CoppockParams;
pub const coppockLookback = mom_comp.coppockLookback;
pub const CoppockStream = mom_comp.CoppockStream;
pub const EriParams = mom_comp.EriParams;
pub const eriLookback = mom_comp.eriLookback;
pub const EriStream = mom_comp.EriStream;
pub const DoscParams = mom_comp.DoscParams;
pub const doscLookback = mom_comp.doscLookback;
pub const DoscStream = mom_comp.DoscStream;
pub const FisherParams = mom_comp.FisherParams;
pub const fisherLookback = mom_comp.fisherLookback;
pub const FisherStream = mom_comp.FisherStream;
pub const PsoParams = mom_comp.PsoParams;
pub const psoLookback = mom_comp.psoLookback;
pub const PsoStream = mom_comp.PsoStream;
pub const SmiParams = mom_comp.SmiParams;
pub const smiLookback = mom_comp.smiLookback;
pub const SmiStream = mom_comp.SmiStream;
pub const TsiParams = mom_comp.TsiParams;
pub const tsiLookback = mom_comp.tsiLookback;
pub const TsiStream = mom_comp.TsiStream;
pub const WavetrendParams = mom_comp.WavetrendParams;
pub const wavetrendLookback = mom_comp.wavetrendLookback;
pub const WavetrendStream = mom_comp.WavetrendStream;
pub const trix = mom_comp.trix;
pub const apo = mom_comp.apo;
pub const ppo = mom_comp.ppo;
pub const coppock = mom_comp.coppock;
pub const eri = mom_comp.eri;
pub const dosc = mom_comp.dosc;
pub const fisher = mom_comp.fisher;
pub const pso = mom_comp.pso;
pub const smi = mom_comp.smi;
pub const tsi = mom_comp.tsi;
pub const wavetrend = mom_comp.wavetrend;
pub const KstParams = mom_comp2.KstParams;
pub const KstextParams = mom_comp2.KstextParams;
pub const kstLookback = mom_comp2.kstLookback;
pub const KstStream = mom_comp2.KstStream;
pub const kstextLookback = mom_comp2.kstextLookback;
pub const KstextStream = mom_comp2.KstextStream;
pub const KdjParams = mom_comp2.KdjParams;
pub const kdjLookback = mom_comp2.kdjLookback;
pub const KdjStream = mom_comp2.KdjStream;
pub const StochrsiParams = mom_comp2.StochrsiParams;
pub const stochrsiLookback = mom_comp2.stochrsiLookback;
pub const StochrsiStream = mom_comp2.StochrsiStream;
pub const CrsiParams = mom_comp2.CrsiParams;
pub const crsiLookback = mom_comp2.crsiLookback;
pub const CrsiStream = mom_comp2.CrsiStream;
pub const StcParams = mom_comp2.StcParams;
pub const stcLookback = mom_comp2.stcLookback;
pub const StcStream = mom_comp2.StcStream;
pub const SqzmomParams = mom_comp2.SqzmomParams;
pub const sqzmomLookback = mom_comp2.sqzmomLookback;
pub const SqzmomStream = mom_comp2.SqzmomStream;
pub const kst = mom_comp2.kst;
pub const kstext = mom_comp2.kstext;
pub const kdj = mom_comp2.kdj;
pub const stochrsi = mom_comp2.stochrsi;
pub const crsi = mom_comp2.crsi;
pub const stc = mom_comp2.stc;
pub const sqzmom = mom_comp2.sqzmom;
// END momentum exports
// BEGIN candles exports
/// The 61 candlestick-pattern functions (`candles.cdldoji(...)`), see candles.zig.
pub const candles = candles_;
// END candles exports

// BEGIN extra exports
// Functions beyond TA-Lib (utility vectors, statistics, moving averages / stops, oscillators): see SPEC.md, "Beyond TA-Lib".
pub const absLookback = extra_util_.absLookback;
pub const abs = extra_util_.abs;
pub const AbsStream = extra_util_.AbsStream;
pub const roundLookback = extra_util_.roundLookback;
pub const round = extra_util_.round;
pub const RoundStream = extra_util_.RoundStream;
pub const truncLookback = extra_util_.truncLookback;
pub const trunc = extra_util_.trunc;
pub const TruncStream = extra_util_.TruncStream;
pub const todegLookback = extra_util_.todegLookback;
pub const todeg = extra_util_.todeg;
pub const TodegStream = extra_util_.TodegStream;
pub const toradLookback = extra_util_.toradLookback;
pub const torad = extra_util_.torad;
pub const ToradStream = extra_util_.ToradStream;
pub const LagParams = extra_util_.LagParams;
pub const DecayParams = extra_util_.DecayParams;
pub const EdecayParams = extra_util_.EdecayParams;
pub const lagLookback = extra_util_.lagLookback;
pub const lag = extra_util_.lag;
pub const LagStream = extra_util_.LagStream;
pub const decayLookback = extra_util_.decayLookback;
pub const decay = extra_util_.decay;
pub const DecayStream = extra_util_.DecayStream;
pub const edecayLookback = extra_util_.edecayLookback;
pub const edecay = extra_util_.edecay;
pub const EdecayStream = extra_util_.EdecayStream;
pub const crossoverLookback = extra_util_.crossoverLookback;
pub const crossover = extra_util_.crossover;
pub const CrossoverStream = extra_util_.CrossoverStream;
pub const crossanyLookback = extra_util_.crossanyLookback;
pub const crossany = extra_util_.crossany;
pub const CrossanyStream = extra_util_.CrossanyStream;
pub const ZscoreParams = extra_stats_.ZscoreParams;
pub const SkewParams = extra_stats_.SkewParams;
pub const EntropyParams = extra_stats_.EntropyParams;
pub const EntropyMode = extra_stats_.EntropyMode;
pub const MadParams = extra_stats_.MadParams;
pub const MadKind = extra_stats_.MadKind;
pub const StderrParams = extra_stats_.StderrParams;
pub const UiParams = extra_stats_.UiParams;
pub const VolatilityParams = extra_stats_.VolatilityParams;
pub const ReturnParams = extra_stats_.ReturnParams;
pub const zscoreLookback = extra_stats_.zscoreLookback;
pub const zscore = extra_stats_.zscore;
pub const ZscoreStream = extra_stats_.ZscoreStream;
pub const skewLookback = extra_stats_.skewLookback;
pub const skew = extra_stats_.skew;
pub const SkewStream = extra_stats_.SkewStream;
pub const entropyLookback = extra_stats_.entropyLookback;
pub const entropy = extra_stats_.entropy;
pub const EntropyStream = extra_stats_.EntropyStream;
pub const madLookback = extra_stats_.madLookback;
pub const mad = extra_stats_.mad;
pub const MadStream = extra_stats_.MadStream;
pub const stderrLookback = extra_stats_.stderrLookback;
pub const stderr = extra_stats_.stderr;
pub const StderrStream = extra_stats_.StderrStream;
pub const uiLookback = extra_stats_.uiLookback;
pub const ui = extra_stats_.ui;
pub const UiStream = extra_stats_.UiStream;
pub const volatilityLookback = extra_stats_.volatilityLookback;
pub const volatility = extra_stats_.volatility;
pub const VolatilityStream = extra_stats_.VolatilityStream;
pub const logReturnLookback = extra_stats_.logReturnLookback;
pub const logReturn = extra_stats_.logReturn;
pub const LogReturnStream = extra_stats_.LogReturnStream;
pub const percentReturnLookback = extra_stats_.percentReturnLookback;
pub const percentReturn = extra_stats_.percentReturn;
pub const PercentReturnStream = extra_stats_.PercentReturnStream;
pub const FwmaParams = extra_ma_.FwmaParams;
pub const PwmaParams = extra_ma_.PwmaParams;
pub const SinwmaParams = extra_ma_.SinwmaParams;
pub const HwmaParams = extra_ma_.HwmaParams;
pub const HwcParams = extra_ma_.HwcParams;
pub const HwcOut = extra_ma_.HwcOut;
pub const SsfParams = extra_ma_.SsfParams;
pub const Ssf3Params = extra_ma_.Ssf3Params;
pub const HiloParams = extra_ma_.HiloParams;
pub const HiloOut = extra_ma_.HiloOut;
pub const ChandelierParams = extra_ma_.ChandelierParams;
pub const ChandelierOut = extra_ma_.ChandelierOut;
pub const VoscParams = extra_ma_.VoscParams;
pub const fwmaLookback = extra_ma_.fwmaLookback;
pub const fwma = extra_ma_.fwma;
pub const FwmaStream = extra_ma_.FwmaStream;
pub const pwmaLookback = extra_ma_.pwmaLookback;
pub const pwma = extra_ma_.pwma;
pub const PwmaStream = extra_ma_.PwmaStream;
pub const sinwmaLookback = extra_ma_.sinwmaLookback;
pub const sinwma = extra_ma_.sinwma;
pub const SinwmaStream = extra_ma_.SinwmaStream;
pub const hwmaLookback = extra_ma_.hwmaLookback;
pub const hwma = extra_ma_.hwma;
pub const HwmaStream = extra_ma_.HwmaStream;
pub const hwcLookback = extra_ma_.hwcLookback;
pub const hwc = extra_ma_.hwc;
pub const HwcStream = extra_ma_.HwcStream;
pub const ssfLookback = extra_ma_.ssfLookback;
pub const ssf = extra_ma_.ssf;
pub const SsfStream = extra_ma_.SsfStream;
pub const ssf3Lookback = extra_ma_.ssf3Lookback;
pub const ssf3 = extra_ma_.ssf3;
pub const Ssf3Stream = extra_ma_.Ssf3Stream;
pub const hiloLookback = extra_ma_.hiloLookback;
pub const hilo = extra_ma_.hilo;
pub const HiloStream = extra_ma_.HiloStream;
pub const chandelierLookback = extra_ma_.chandelierLookback;
pub const chandelier = extra_ma_.chandelier;
pub const ChandelierStream = extra_ma_.ChandelierStream;
pub const voscLookback = extra_ma_.voscLookback;
pub const vosc = extra_ma_.vosc;
pub const VoscStream = extra_ma_.VoscStream;
pub const BiasParams = extra_osc_.BiasParams;
pub const BrarParams = extra_osc_.BrarParams;
pub const BrarOut = extra_osc_.BrarOut;
pub const PgoParams = extra_osc_.PgoParams;
pub const PslParams = extra_osc_.PslParams;
pub const RvgiParams = extra_osc_.RvgiParams;
pub const RvgiOut = extra_osc_.RvgiOut;
pub const biasLookback = extra_osc_.biasLookback;
pub const bias = extra_osc_.bias;
pub const BiasStream = extra_osc_.BiasStream;
pub const brarLookback = extra_osc_.brarLookback;
pub const brar = extra_osc_.brar;
pub const BrarStream = extra_osc_.BrarStream;
pub const pgoLookback = extra_osc_.pgoLookback;
pub const pgo = extra_osc_.pgo;
pub const PgoStream = extra_osc_.PgoStream;
pub const pslLookback = extra_osc_.pslLookback;
pub const psl = extra_osc_.psl;
pub const PslStream = extra_osc_.PslStream;
pub const rvgiLookback = extra_osc_.rvgiLookback;
pub const rvgi = extra_osc_.rvgi;
pub const RvgiStream = extra_osc_.RvgiStream;
pub const pvolLookback = extra_osc_.pvolLookback;
pub const pvol = extra_osc_.pvol;
pub const PvolStream = extra_osc_.PvolStream;
pub const pvrLookback = extra_osc_.pvrLookback;
pub const pvr = extra_osc_.pvr;
pub const PvrStream = extra_osc_.PvrStream;
pub const pdistLookback = extra_osc_.pdistLookback;
pub const pdist = extra_osc_.pdist;
pub const PdistStream = extra_osc_.PdistStream;

/// The function table (names, groups, inputs, outputs, parameters with defaults) and the lookback by name: see catalog.zig.
pub const catalog = catalog_;
/// The optional strict layer: refuse NaN / infinite input and impossible bars instead of propagating them: see validate.zig.
pub const validate = validate_;
// END extra exports

test {
    _ = core;
    _ = smooth;
    _ = window;
    _ = rsi_;
    _ = range;
    _ = macd_;
    _ = bands;
    _ = stoch_;
    _ = mavg;
    _ = overlap;
    _ = trend_;
    _ = channels;
    _ = hist;
    _ = @import("overlap_test.zig");
    // BEGIN cycle tests
    _ = cycle_;
    _ = mathtx_;
    _ = @import("xmath.zig");
    _ = @import("vmath.zig");
    // END cycle tests
    // BEGIN vs tests
    _ = volume_;
    _ = volatility_;
    _ = pricetx_;
    _ = statistic_;
    _ = mathops_;
    // END vs tests
    // BEGIN extra tests
    _ = extra_util_;
    _ = extra_stats_;
    _ = extra_ma_;
    _ = extra_osc_;
    _ = @import("xkit.zig");
    _ = catalog_;
    _ = validate_;
    // END extra tests
    _ = mom_comp2;
    _ = mom_comp;
    _ = mom_cg;
    _ = mom_wilder;
    _ = mom_simple;
    // BEGIN candles tests
    _ = candles_;
    _ = @import("candles_core.zig");
    _ = @import("candles_test.zig");
    _ = @import("candles_diff_test.zig");
    // END candles tests
    _ = @import("testhelp.zig");
    _ = @import("vs_kit.zig");
    _ = @import("oracle_test.zig");
    _ = @import("extra_oracle_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("audit_test.zig");
    _ = @import("mutation_test.zig");
}

test "root: the module doc example runs" {
    var closes: [20]f64 = undefined;
    for (&closes, 0..) |*c, i| c.* = @floatFromInt(i);
    var out: [20]f64 = undefined;
    const lb = try ema(f64, &closes, &out, .{ .period = 12 });
    try std.testing.expectEqual(@as(usize, 11), lb);
    try std.testing.expectEqual(lb, try emaLookback(.{ .period = 12 }));
    var s = try EmaStream(f64).init(.{ .period = 12 });
    var last: ?f64 = null;
    for (closes) |c| last = s.update(c) orelse last;
    try std.testing.expectEqual(out[19], last.?);
}
