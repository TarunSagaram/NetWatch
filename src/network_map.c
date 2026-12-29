#include "network_map.h"

#include <math.h>

#define NODE_W 92
#define NODE_H 76
#define DOT 44        /* the round icon at the top of a node */
#define SPACING 122   /* along a ring; keeps neighbours apart in any direction */
#define RING_X 104    /* least distance between rings */
#define RING_Y 88
#define MIN_HEIGHT 300

typedef struct {
    guint32 address;
    gboolean centre;
    GtkWidget *button, *icon, *label;
    float x, y; /* the middle of its dot */
} Node;

struct _NetworkMap {
    GtkWidget parent;
    GPtrArray *nodes; /* Node, by address */
    guint32 chosen;
};
G_DEFINE_FINAL_TYPE(NetworkMap, network_map, GTK_TYPE_WIDGET)

static guint device_chosen;

const char *device_label(const Device *device, char buffer[LAN_ADDRESS_LEN])
{
    if (device->name[0])
        return device->name;
    lan_address_text(device->address, buffer);
    return buffer;
}

const char *device_icon(DeviceKind kind)
{
    static const char *const icons[] = {
        [KIND_UNKNOWN] = "network-wired-symbolic", [KIND_SELF] = "user-home-symbolic",
        [KIND_ROUTER] = "network-wireless-symbolic", [KIND_PRINTER] = "printer-symbolic",
        [KIND_CAMERA] = "camera-video-symbolic", [KIND_TV] = "media-playback-start-symbolic",
        [KIND_PHONE] = "phone-symbolic", [KIND_COMPUTER] = "computer-symbolic",
    };
    return icons[kind];
}

/* ---- Placing the devices ---- */

typedef struct {
    int rings;
    int capacity[8];
    int total;
} Rings;

static double ring_length(double rx, double ry)
{
    return G_PI * (3 * (rx + ry) - sqrt((3 * rx + ry) * (rx + 3 * ry)));
}

/* Uses as few rings as will hold n devices. total is less than n if none will. */
static Rings plan_rings(int width, int height, int n)
{
    double rx = (width - NODE_W) / 2.0, ry = (height - NODE_H) / 2.0;
    int most = CLAMP((int)MIN(rx / RING_X, ry / RING_Y), 1, 8);
    Rings plan = { 0 };

    for (plan.rings = 1;; plan.rings++) {
        plan.total = 0;
        for (int i = 0; i < plan.rings; i++) {
            double part = (i + 1.0) / plan.rings;
            plan.capacity[i] = MAX(1, (int)(ring_length(rx * part, ry * part) / SPACING));
            plan.total += plan.capacity[i];
        }
        if (plan.total >= n || plan.rings == most)
            return plan;
    }
}

static Node *centre_node(NetworkMap *self)
{
    for (guint i = 0; i < self->nodes->len; i++) {
        Node *node = g_ptr_array_index(self->nodes, i);
        if (node->centre)
            return node;
    }
    return NULL;
}

static int count_around(NetworkMap *self)
{
    return (int)self->nodes->len - (centre_node(self) != NULL);
}

static void network_map_measure(GtkWidget *widget, GtkOrientation orientation, int for_size,
                                int *min, int *natural, int *min_baseline, int *nat_baseline)
{
    NetworkMap *self = NETWORK_MAP(widget);
    *min_baseline = *nat_baseline = -1;
    if (orientation == GTK_ORIENTATION_HORIZONTAL) {
        *min = 3 * NODE_W;
        *natural = 520;
    } else {
        int width = for_size > 0 ? for_size : 520, height = MIN_HEIGHT;
        while (plan_rings(width, height, count_around(self)).total < count_around(self))
            height += 40;
        *min = *natural = height;
    }
    /* GTK insists that children are measured before they are placed. */
    for (guint i = 0; i < self->nodes->len; i++)
        gtk_widget_measure(((Node *)g_ptr_array_index(self->nodes, i))->button, orientation, -1,
                           NULL, NULL, NULL, NULL);
}

static void place(Node *node, double x, double y)
{
    node->x = (float)x;
    node->y = (float)y;
    GskTransform *move = gsk_transform_translate(
        NULL, &GRAPHENE_POINT_INIT((float)round(x - NODE_W / 2.0), (float)round(y - DOT / 2.0)));
    gtk_widget_allocate(node->button, NODE_W, NODE_H, -1, move);
}

static void network_map_size_allocate(GtkWidget *widget, int width, int height, int baseline)
{
    NetworkMap *self = NETWORK_MAP(widget);
    (void)baseline;
    double cx = width / 2.0, cy = (height - NODE_H + DOT) / 2.0;
    double rx = (width - NODE_W) / 2.0, ry = (height - NODE_H) / 2.0;
    int n = count_around(self), done = 0;
    Node *centre = centre_node(self);
    if (centre)
        place(centre, cx, cy);
    if (n == 0)
        return;

    Rings plan = plan_rings(width, height, n);
    int ring = 0, on_ring = 0, here = 0;
    for (guint i = 0; i < self->nodes->len; i++) {
        Node *node = g_ptr_array_index(self->nodes, i);
        if (node == centre)
            continue;
        if (on_ring == here) { /* the next ring gets its share of what is left */
            int room = 0;
            for (int r = ring; r < plan.rings; r++)
                room += plan.capacity[r];
            here = ring == plan.rings - 1
                ? n - done : (int)round((double)(n - done) * plan.capacity[ring] / room);
            here = MAX(here, 1);
            on_ring = 0;
            ring++;
        }
        double part = (double)ring / plan.rings;
        /* Equal steps along the ellipse, found by walking it. Starts at the top
         * right, so that a single device does not sit right above the centre. */
        double a = rx * part, b = ry * part;
        double target = ring_length(a, b) * on_ring / here, walked = 0;
        double angle = -G_PI / 4 + ring * 0.5;
        const double step = G_PI / 720;
        while (walked < target) {
            walked += step * hypot(a * sin(angle), b * cos(angle));
            angle += step;
        }
        place(node, cx + a * cos(angle), cy + b * sin(angle));
        on_ring++;
        done++;
    }
}

static void network_map_snapshot(GtkWidget *widget, GtkSnapshot *snapshot)
{
    NetworkMap *self = NETWORK_MAP(widget);
    Node *centre = centre_node(self);
    GdkRGBA color;
    gtk_widget_get_color(widget, &color);

    for (guint i = 0; centre && i < self->nodes->len; i++) {
        const Node *node = g_ptr_array_index(self->nodes, i);
        double dx = node->x - centre->x, dy = node->y - centre->y, length = hypot(dx, dy);
        if (node == centre || length < DOT)
            continue;
        GdkRGBA line = color;
        gboolean chosen = self->chosen && (node->address == self->chosen);
        line.alpha = chosen ? 0.9f : 0.22f;
        gtk_snapshot_save(snapshot);
        gtk_snapshot_translate(snapshot, &GRAPHENE_POINT_INIT(centre->x, centre->y));
        gtk_snapshot_rotate(snapshot, (float)(atan2(dy, dx) * 180 / G_PI));
        gtk_snapshot_append_color(snapshot, &line,
                                  &GRAPHENE_RECT_INIT(DOT / 2.f + 2, -1, (float)length - DOT - 4,
                                                      2));
        gtk_snapshot_restore(snapshot);
    }
    GTK_WIDGET_CLASS(network_map_parent_class)->snapshot(widget, snapshot);
}

/* ---- Devices ---- */

static void on_clicked(GtkButton *button, NetworkMap *self)
{
    guint address = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "address"));
    g_signal_emit(self, device_chosen, 0, address);
}

static Node *node_new(NetworkMap *self, guint32 address)
{
    Node *node = g_new0(Node, 1);
    node->address = address;
    node->icon = gtk_image_new();
    gtk_widget_add_css_class(node->icon, "node-dot");
    gtk_widget_set_halign(node->icon, GTK_ALIGN_CENTER);
    node->label = gtk_label_new(NULL);
    gtk_label_set_ellipsize(GTK_LABEL(node->label), PANGO_ELLIPSIZE_END);
    gtk_widget_set_halign(node->label, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(node->label, "caption");
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_box_append(GTK_BOX(box), node->icon);
    gtk_box_append(GTK_BOX(box), node->label);

    node->button = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(node->button), box);
    gtk_widget_add_css_class(node->button, "node");
    g_object_set_data(G_OBJECT(node->button), "address", GUINT_TO_POINTER(address));
    g_signal_connect(node->button, "clicked", G_CALLBACK(on_clicked), self);
    return node;
}

static void set_class(GtkWidget *widget, const char *name, gboolean on)
{
    if (on)
        gtk_widget_add_css_class(widget, name);
    else
        gtk_widget_remove_css_class(widget, name);
}

void network_map_put(NetworkMap *self, const Device *device)
{
    guint at = 0;
    Node *node = NULL;
    for (; at < self->nodes->len; at++) {
        Node *other = g_ptr_array_index(self->nodes, at);
        if (other->address == device->address)
            node = other;
        if (other->address >= device->address)
            break;
    }
    if (!node) {
        node = node_new(self, device->address);
        /* Keyboard focus moves in the order of the children. */
        GtkWidget *before = at > 0 ? ((Node *)g_ptr_array_index(self->nodes, at - 1))->button
                                   : NULL;
        gtk_widget_insert_after(node->button, GTK_WIDGET(self), before);
        g_ptr_array_insert(self->nodes, (int)at, node);
    }

    char buffer[LAN_ADDRESS_LEN], address[LAN_ADDRESS_LEN];
    const char *label = device_label(device, buffer);
    lan_address_text(device->address, address);
    node->centre = device->is_router;
    gtk_label_set_text(GTK_LABEL(node->label), label);
    gtk_image_set_from_icon_name(GTK_IMAGE(node->icon), device_icon(device_kind(device)));
    set_class(node->button, "has-open", device->n_open > 0);
    set_class(node->button, "self", device->is_self);
    char *ports = device->only_heard ? g_strdup("ports not checked")
                                     : g_strdup_printf("%u open port%s", device->n_open,
                                                       device->n_open == 1 ? "" : "s");
    char *tip = g_strdup_printf("%s%s%s, %s", label, device->name[0] ? " · " : "",
                                device->name[0] ? address : "", ports);
    g_free(ports);
    gtk_widget_set_tooltip_text(node->button, tip);
    gtk_accessible_update_property(GTK_ACCESSIBLE(node->button), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   tip, -1);
    g_free(tip);
    gtk_widget_queue_resize(GTK_WIDGET(self));
}

void network_map_set_glow(NetworkMap *self, guint32 address, gboolean glow)
{
    for (guint i = 0; i < self->nodes->len; i++) {
        Node *node = g_ptr_array_index(self->nodes, i);
        if (node->address == address)
            set_class(node->button, "heard", glow);
    }
}

void network_map_choose(NetworkMap *self, guint32 address)
{
    self->chosen = address;
    for (guint i = 0; i < self->nodes->len; i++) {
        Node *node = g_ptr_array_index(self->nodes, i);
        set_class(node->button, "chosen", address && node->address == address);
    }
    gtk_widget_queue_draw(GTK_WIDGET(self));
}

void network_map_clear(NetworkMap *self)
{
    for (guint i = 0; i < self->nodes->len; i++)
        gtk_widget_unparent(((Node *)g_ptr_array_index(self->nodes, i))->button);
    g_ptr_array_set_size(self->nodes, 0);
    self->chosen = 0;
    gtk_widget_queue_resize(GTK_WIDGET(self));
}

static GtkSizeRequestMode network_map_request_mode(GtkWidget *widget)
{
    (void)widget;
    return GTK_SIZE_REQUEST_HEIGHT_FOR_WIDTH;
}

static void network_map_dispose(GObject *object)
{
    network_map_clear(NETWORK_MAP(object));
    G_OBJECT_CLASS(network_map_parent_class)->dispose(object);
}

static void network_map_finalize(GObject *object)
{
    g_ptr_array_unref(NETWORK_MAP(object)->nodes);
    G_OBJECT_CLASS(network_map_parent_class)->finalize(object);
}

static void network_map_class_init(NetworkMapClass *klass)
{
    GtkWidgetClass *widget = GTK_WIDGET_CLASS(klass);
    G_OBJECT_CLASS(klass)->dispose = network_map_dispose;
    G_OBJECT_CLASS(klass)->finalize = network_map_finalize;
    widget->get_request_mode = network_map_request_mode;
    widget->measure = network_map_measure;
    widget->size_allocate = network_map_size_allocate;
    widget->snapshot = network_map_snapshot;
    device_chosen = g_signal_new("device-chosen", NETWORK_TYPE_MAP, G_SIGNAL_RUN_LAST, 0, NULL,
                                 NULL, NULL, G_TYPE_NONE, 1, G_TYPE_UINT);
}

static void network_map_init(NetworkMap *self)
{
    self->nodes = g_ptr_array_new_with_free_func(g_free);
}

GtkWidget *network_map_new(void)
{
    return g_object_new(NETWORK_TYPE_MAP, NULL);
}
