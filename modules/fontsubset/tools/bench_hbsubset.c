// SPDX-License-Identifier: MIT
//
// The hb-subset side of `tools/bench.zig` (`zig build bench-fontsubset`), which
// compiles it:
//
//     bench_hbsubset <work dir> <workload>
//
// Reads `<work dir>/<workload>.job` (written by the Zig side) and prints
// `<workload> TAB ns/op TAB count` to stdout, the version to stderr. One
// operation is, from the font's bytes in memory: open (blob and face), take
// the glyphs of the text, subset (HarfBuzz's default layout features, hinting
// kept, all names kept), pin the variation axes if the job has any, and have
// the font file in memory. A `load` job only opens the font and maps one
// character. Process start is outside the timing. Timing: the batch doubles
// until it takes over 100 ms, then the best of five batches, the last doubling
// one among them.
#include <hb.h>
#include <hb-subset.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct job {
    char font[512], text[256], mode[8];
    unsigned face;
    hb_tag_t tags[16];
    float values[16];
    unsigned axes;
};

static void die(const char *what) {
    fprintf(stderr, "bench_hbsubset: %s\n", what);
    exit(1);
}

static char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) die(path);
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    rewind(f);
    char *data = malloc((size_t)n + 1);
    if (!data || fread(data, 1, (size_t)n, f) != (size_t)n) die("read");
    data[n] = 0;
    fclose(f);
    *len = (size_t)n;
    return data;
}

// The value of a string key in the one-line job the Zig side writes.
static void field(const char *json, const char *key, char *out, size_t cap) {
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) die(key);
    p += strlen(pat);
    const char *end = strchr(p, '"');
    if (!end || (size_t)(end - p) >= cap) die(key);
    memcpy(out, p, (size_t)(end - p));
    out[end - p] = 0;
}

static void read_job(const char *path, struct job *j) {
    size_t len;
    char *json = slurp(path, &len);
    memset(j, 0, sizeof *j);
    field(json, "font", j->font, sizeof j->font);
    field(json, "text", j->text, sizeof j->text);
    field(json, "mode", j->mode, sizeof j->mode);
    const char *p = strstr(json, "\"face\":");
    if (!p) die("face");
    j->face = (unsigned)strtoul(p + 7, NULL, 10);
    p = strstr(json, "\"axes\":{");
    if (!p) die("axes");
    p += 8;
    while (*p == '"' && j->axes < 16) {
        j->tags[j->axes] = hb_tag_from_string(p + 1, 4);
        char *end;
        j->values[j->axes++] = strtof(p + 7, &end); // past "xxxx":
        p = *end == ',' ? end + 1 : end;
    }
    free(json);
}

static const char *font_data, *text_data;
static size_t font_len, text_len;
static struct job job;

static unsigned run(void) {
    hb_blob_t *blob = hb_blob_create(font_data, (unsigned)font_len, HB_MEMORY_MODE_READONLY, NULL, NULL);
    hb_face_t *face = hb_face_create(blob, job.face);
    unsigned count;
    if (!strcmp(job.mode, "load")) {
        hb_font_t *font = hb_font_create(face);
        hb_codepoint_t g;
        hb_font_get_nominal_glyph(font, 'A', &g);
        count = hb_face_get_glyph_count(face);
        hb_font_destroy(font);
    } else {
        hb_subset_input_t *in = hb_subset_input_create_or_fail();
        if (!in) die("input");
        hb_set_t *unicodes = hb_subset_input_unicode_set(in);
        hb_buffer_t *buf = hb_buffer_create();
        hb_buffer_add_utf8(buf, text_data, (int)text_len, 0, (int)text_len);
        unsigned n;
        const hb_glyph_info_t *info = hb_buffer_get_glyph_infos(buf, &n);
        for (unsigned i = 0; i < n; i++) hb_set_add(unicodes, info[i].codepoint);
        hb_buffer_destroy(buf);
        hb_subset_input_set_flags(in, HB_SUBSET_FLAGS_NOTDEF_OUTLINE);
        hb_set_t *names = hb_subset_input_set(in, HB_SUBSET_SETS_NAME_ID);
        hb_set_clear(names);
        hb_set_invert(names);
        hb_set_t *langs = hb_subset_input_set(in, HB_SUBSET_SETS_NAME_LANG_ID);
        hb_set_clear(langs);
        hb_set_invert(langs);
        hb_set_t *drop = hb_subset_input_set(in, HB_SUBSET_SETS_DROP_TABLE_TAG);
        hb_set_add(drop, HB_TAG('M', 'A', 'T', 'H'));
        hb_set_add(drop, HB_TAG('F', 'F', 'T', 'M'));
        if (!strcmp(job.mode, "pdf")) {
            hb_set_add(drop, HB_TAG('G', 'S', 'U', 'B'));
            hb_set_add(drop, HB_TAG('G', 'P', 'O', 'S'));
            hb_set_add(drop, HB_TAG('G', 'D', 'E', 'F'));
        }
        for (unsigned i = 0; i < job.axes; i++)
            if (!hb_subset_input_pin_axis_location(in, face, job.tags[i], job.values[i])) die("axis");
        hb_face_t *sub = hb_subset_or_fail(face, in);
        if (!sub) die("subset");
        hb_blob_t *out = hb_face_reference_blob(sub);
        if (!hb_blob_get_length(out)) die("empty subset");
        count = hb_face_get_glyph_count(sub);
        hb_blob_destroy(out);
        hb_face_destroy(sub);
        hb_subset_input_destroy(in);
    }
    hb_face_destroy(face);
    hb_blob_destroy(blob);
    return count;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}

static double batch(unsigned long n, unsigned *count) {
    double t = now();
    for (unsigned long i = 0; i < n; i++) *count = run();
    return now() - t;
}

int main(int argc, char **argv) {
    if (argc != 3) die("usage: bench_hbsubset <work dir> <workload>");
    char path[1024];
    snprintf(path, sizeof path, "%s/%s.job", argv[1], argv[2]);
    read_job(path, &job);
    font_data = slurp(job.font, &font_len);
    snprintf(path, sizeof path, "%s/%s", argv[1], job.text);
    text_data = slurp(path, &text_len);

    unsigned long n = 1;
    unsigned count = 0;
    double probe;
    while ((probe = batch(n, &count)) <= 1e8) n *= 2;
    double best = probe;
    for (int i = 0; i < 4; i++) {
        double t = batch(n, &count);
        if (t < best) best = t;
    }
    fprintf(stderr, "HarfBuzz %s (hb-subset)\n", hb_version_string());
    printf("%s\t%.1f\t%u\n", argv[2], best / n, count);
    return 0;
}
