/* Draws the report as an A4 document. */
#include "report.h"

#include <cairo-pdf.h>
#include <pango/pangocairo.h>

#define PAGE_W 595.0 /* A4, in points */
#define PAGE_H 842.0
#define MARGIN 50.0
#define BOTTOM (PAGE_H - 62.0) /* above the page number */
#define WIDTH (PAGE_W - 2 * MARGIN)

typedef struct { double r, g, b; } Color;

static const Color INK = { 0.04, 0.17, 0.19 };
static const Color DIM = { 0.30, 0.41, 0.42 };
static const Color LINE = { 0.84, 0.89, 0.88 };
static const Color WHITE = { 1, 1, 1 };
static const Color RISK[] = { { 0.04, 0.45, 0.45 }, { 0.04, 0.45, 0.45 }, { 0.49, 0.34, 0.02 },
                              { 0.72, 0.21, 0.06 }, { 0.66, 0.13, 0.03 } };

typedef struct {
    cairo_t *cr;
    double y;
    int page, pages; /* pages is 0 while counting them */
} Doc;

static void set_color(Doc *doc, Color color)
{
    cairo_set_source_rgb(doc->cr, color.r, color.g, color.b);
}

static PangoLayout *layout_new(Doc *doc, const char *font, double width, const char *text)
{
    PangoLayout *layout = pango_cairo_create_layout(doc->cr);
    PangoFontDescription *description = pango_font_description_from_string(font);
    char *clean = g_utf8_make_valid(text, -1);
    pango_layout_set_font_description(layout, description);
    pango_layout_set_width(layout, (int)(width * PANGO_SCALE));
    pango_layout_set_wrap(layout, PANGO_WRAP_WORD_CHAR);
    pango_layout_set_text(layout, clean, -1);
    g_free(clean);
    pango_font_description_free(description);
    return layout;
}

static double layout_height(PangoLayout *layout)
{
    int height;
    pango_layout_get_size(layout, NULL, &height);
    return (double)height / PANGO_SCALE;
}

static void end_page(Doc *doc)
{
    char *text = doc->pages ? g_strdup_printf("NetWatch security report · page %d of %d",
                                              doc->page, doc->pages) : g_strdup("");
    PangoLayout *layout = layout_new(doc, "Sans 8", WIDTH, text);
    set_color(doc, DIM);
    cairo_move_to(doc->cr, MARGIN, PAGE_H - 40);
    pango_cairo_show_layout(doc->cr, layout);
    g_object_unref(layout);
    g_free(text);
    cairo_show_page(doc->cr);
}

/* Starts a new page unless this much still fits. */
static void need(Doc *doc, double height)
{
    if (doc->y + height <= BOTTOM || doc->y <= MARGIN)
        return;
    end_page(doc);
    doc->page++;
    doc->y = MARGIN;
}

/* Writes text below what is there, line by line so it can cross pages. */
static void put_text(Doc *doc, const char *font, Color color, double indent, const char *text)
{
    PangoLayout *layout = layout_new(doc, font, WIDTH - indent, text);
    PangoLayoutIter *iter = pango_layout_get_iter(layout);
    do {
        PangoRectangle box;
        pango_layout_iter_get_line_extents(iter, NULL, &box);
        double height = (double)box.height / PANGO_SCALE;
        need(doc, height);
        double baseline = (double)(pango_layout_iter_get_baseline(iter) - box.y) / PANGO_SCALE;
        set_color(doc, color);
        cairo_move_to(doc->cr, MARGIN + indent, doc->y + baseline);
        pango_cairo_show_layout_line(doc->cr, pango_layout_iter_get_line_readonly(iter));
        doc->y += height;
    } while (pango_layout_iter_next_line(iter));
    pango_layout_iter_free(iter);
    g_object_unref(layout);
}

static void put_heading(Doc *doc, const char *text)
{
    doc->y += 20;
    need(doc, 80); /* never alone at the end of a page */
    put_text(doc, "Sans Bold 14", INK, 0, text);
    doc->y += 6;
}

static void put_line(Doc *doc)
{
    set_color(doc, LINE);
    cairo_rectangle(doc->cr, MARGIN, doc->y, WIDTH, 0.8);
    cairo_fill(doc->cr);
}

static void put_rating(Doc *doc, const Report *report)
{
    PangoLayout *name = layout_new(doc, "Sans Heavy 24", WIDTH - 40, report_risk_name(report->risk));
    PangoLayout *summary = layout_new(doc, "Sans 10.5", WIDTH - 40, report->summary);
    double name_height = layout_height(name), height = name_height + layout_height(summary) + 32;
    double r = 12, x = MARGIN, y = doc->y;

    cairo_new_sub_path(doc->cr);
    cairo_arc(doc->cr, x + WIDTH - r, y + r, r, -G_PI / 2, 0);
    cairo_arc(doc->cr, x + WIDTH - r, y + height - r, r, 0, G_PI / 2);
    cairo_arc(doc->cr, x + r, y + height - r, r, G_PI / 2, G_PI);
    cairo_arc(doc->cr, x + r, y + r, r, G_PI, 1.5 * G_PI);
    cairo_close_path(doc->cr);
    set_color(doc, RISK[report->risk]);
    cairo_fill(doc->cr);
    set_color(doc, WHITE);
    cairo_move_to(doc->cr, x + 20, y + 14);
    pango_cairo_show_layout(doc->cr, name);
    cairo_move_to(doc->cr, x + 20, y + 16 + name_height);
    pango_cairo_show_layout(doc->cr, summary);
    doc->y += height + 16;
    g_object_unref(name);
    g_object_unref(summary);
}

/* One row of cells at the given distances from the left margin. */
static void put_row(Doc *doc, const char *const *cells, const double *at, int n, const char *font,
                    Color color)
{
    PangoLayout *layouts[4];
    double height = 0;
    for (int i = 0; i < n; i++) {
        double end = i + 1 < n ? at[i + 1] - 10 : WIDTH;
        layouts[i] = layout_new(doc, font, end - at[i], cells[i]);
        height = MAX(height, layout_height(layouts[i]));
    }
    need(doc, height + 9);
    set_color(doc, color);
    for (int i = 0; i < n; i++) {
        cairo_move_to(doc->cr, MARGIN + at[i], doc->y + 4);
        pango_cairo_show_layout(doc->cr, layouts[i]);
        g_object_unref(layouts[i]);
    }
    doc->y += height + 8;
    put_line(doc);
}

static void G_GNUC_PRINTF(3, 4) put_fact(Doc *doc, const char *name, const char *format, ...)
{
    static const double at[] = { 0, 110 };
    va_list args;
    va_start(args, format);
    char *value = g_strdup_vprintf(format, args);
    va_end(args);
    put_row(doc, (const char *[]){ name, value }, at, 2, "Sans 10", INK);
    g_free(value);
}

static void put_flaw(Doc *doc, const Flaw *flaw)
{
    char *score = flaw->score > 0 ? g_strdup_printf("%.1f ", flaw->score) : g_strdup("");
    char *title = g_strdup_printf("%s · %s%s · %s%s%s", flaw->id, score,
                                  severity_name(flaw->severity), flaw->software,
                                  flaw->exploited ? " · used in real attacks" : "",
                                  flaw->conditional ? " · only affects some setups" : "");
    doc->y += 7;
    need(doc, 40);
    double top = doc->y;
    put_text(doc, "Sans Bold 9", RISK[flaw->severity], 14, title);
    if (g_ascii_isalnum(flaw->id[0]) && !strpbrk(flaw->id, "'\\")) {
        char *link = g_strdup_printf("rect=[%.0f %.0f %.0f %.0f] "
                                     "uri='https://nvd.nist.gov/vuln/detail/%s'",
                                     MARGIN + 14, top, WIDTH - 14, doc->y - top, flaw->id);
        cairo_tag_begin(doc->cr, CAIRO_TAG_LINK, link);
        cairo_tag_end(doc->cr, CAIRO_TAG_LINK);
        g_free(link);
    }
    put_text(doc, "Sans 9", INK, 14, flaw->summary ? flaw->summary : "");
    g_free(score);
    g_free(title);
}

static void put_finding(Doc *doc, const Finding *finding)
{
    char *tag = g_strdup_printf("%s · port %u", report_risk_name(finding->risk), finding->port);
    char *advice = g_strdup_printf("What to do: %s", finding->advice);
    need(doc, 90);
    put_text(doc, "Sans Bold 9", RISK[finding->risk], 0, tag);
    put_text(doc, "Sans Bold 11.5", INK, 0, finding->title);
    doc->y += 2;
    put_text(doc, "Sans 10", INK, 0, finding->detail);
    doc->y += 3;
    put_text(doc, "Sans Medium 10", INK, 0, advice);
    const FlawList *flaws = finding->flaws;
    for (size_t i = 0; flaws && i < flaws->count && i < REPORT_MAX_FLAWS; i++)
        put_flaw(doc, &flaws->items[i]);
    if (flaws && flaws->count > REPORT_MAX_FLAWS) {
        char *more = g_strdup_printf("The %d most pressing of %zu listed flaws.",
                                     REPORT_MAX_FLAWS, flaws->count);
        doc->y += 7;
        put_text(doc, "Sans 9", DIM, 14, more);
        g_free(more);
    }
    doc->y += 18;
    g_free(tag);
    g_free(advice);
}

static void put_ports(Doc *doc, const ReportScan *scan)
{
    static const double at[] = { 0, 70, 390 };
    if (scan->n_ports == 0)
        return;
    put_heading(doc, "Open ports");
    put_row(doc, (const char *[]){ "Port", "Service", "Answered in" }, at, 3, "Sans 9", DIM);
    for (guint i = 0; i < scan->n_ports; i++) {
        char *service = report_service(&scan->ports[i]);
        char *port = g_strdup_printf("%u", scan->ports[i].port);
        char *latency = g_strdup_printf("%.2f ms", scan->ports[i].latency_ms);
        put_row(doc, (const char *[]){ port, service, latency }, at, 3, "Sans 10", INK);
        g_free(service);
        g_free(port);
        g_free(latency);
    }
}

/* Returns the number of pages. */
static int draw(cairo_surface_t *surface, const ReportScan *scan, const Report *report, int pages)
{
    Doc doc = { .cr = cairo_create(surface), .y = MARGIN, .page = 1, .pages = pages };
    char *when = g_date_time_format(scan->when, "%-d %B %Y, %H:%M");

    put_text(&doc, "Sans 10", DIM, 0, "NetWatch security report");
    put_text(&doc, "Sans Bold 18", INK, 0, scan->target);
    doc.y += 12;
    put_rating(&doc, report);
    put_fact(&doc, "Address", "%s", scan->address);
    put_fact(&doc, "Scanned", "%s, in %.1f seconds", when, scan->seconds);
    put_fact(&doc, "TCP ports", "%u to %u", scan->first, scan->last);
    put_fact(&doc, "Result", "%u open, %u closed, %u filtered", scan->open, scan->closed,
             scan->filtered);
    g_free(when);

    put_heading(&doc, "Findings");
    if (report->findings->len == 0)
        put_text(&doc, "Sans 10", INK, 0, "Nothing that needs attention.");
    for (guint i = 0; i < report->findings->len; i++)
        put_finding(&doc, g_ptr_array_index(report->findings, i));
    put_ports(&doc, scan);

    put_heading(&doc, "What this report can't tell");
    for (guint i = 0; i < report->limits->len; i++) {
        char *limit = g_strdup_printf("• %s", (char *)g_ptr_array_index(report->limits, i));
        put_text(&doc, "Sans 10", INK, 0, limit);
        doc.y += 3;
        g_free(limit);
    }
    doc.y += 16;
    put_text(&doc, "Sans 8.5", DIM, 0, REPORT_RATING_NOTE);
    doc.y += 5;
    put_text(&doc, "Sans 8.5", DIM, 0,
             "Uses data from the NVD API but is not endorsed or certified by the NVD.");
    end_page(&doc);
    cairo_destroy(doc.cr);
    return doc.page;
}

static cairo_status_t append(void *closure, const unsigned char *data, unsigned len)
{
    g_byte_array_append(closure, data, len);
    return CAIRO_STATUS_SUCCESS;
}

GBytes *report_pdf(const ReportScan *scan)
{
    Report *report = report_new(scan);
    GByteArray *file = g_byte_array_new();

    /* Once to count the pages, and once for real. */
    cairo_surface_t *surface = cairo_pdf_surface_create(NULL, PAGE_W, PAGE_H);
    int pages = draw(surface, scan, report, 0);
    cairo_surface_destroy(surface);

    surface = cairo_pdf_surface_create_for_stream(append, file, PAGE_W, PAGE_H);
    char *target = g_utf8_make_valid(scan->target, -1);
    char *title = g_strdup_printf("Security report for %s", target);
    cairo_pdf_surface_set_metadata(surface, CAIRO_PDF_METADATA_TITLE, title);
    draw(surface, scan, report, pages);
    cairo_surface_finish(surface);
    cairo_surface_destroy(surface);
    g_free(title);
    g_free(target);
    report_free(report);
    return g_byte_array_free_to_bytes(file);
}
