#include "checker.h"

#include "nvd.h"
#include "service_probe.h"

/* Ports asked at the same time. Low, to be gentle on the scanned machine. */
#define PROBE_THREADS 16

struct Checker {
    gatomicrefcount refs; /* the owner, and every task that is not finished */
    GCancellable *cancel;
    ScanTarget target;
    char *host;
    CheckerFn on_check;
    gpointer user;
};

typedef struct {
    Checker *checker;
    guint16 port;
    Service service;  /* set for a lookup */
    PortCheck *check; /* set for a delivery */
} Task;

/* ---- PortCheck ---- */

PortCheck *port_check_ref(PortCheck *check)
{
    return g_atomic_rc_box_acquire(check);
}

static void port_check_clear(gpointer data)
{
    PortCheck *check = data;
    flaws_clear(&check->flaws);
    g_free(check->error);
}

void port_check_unref(PortCheck *check)
{
    g_atomic_rc_box_release_full(check, port_check_clear);
}

static PortCheck *port_check_new(guint16 port, const Service *service, CheckState state)
{
    PortCheck *check = g_atomic_rc_box_new0(PortCheck);
    check->port = port;
    check->service = *service;
    check->state = state;
    return check;
}

/* ---- Tasks ---- */

static Task *task_new(Checker *checker, guint16 port)
{
    Task *task = g_new0(Task, 1);
    g_atomic_ref_count_inc(&checker->refs);
    task->checker = checker;
    task->port = port;
    return task;
}

static void checker_unref(Checker *checker)
{
    if (!g_atomic_ref_count_dec(&checker->refs))
        return;
    g_object_unref(checker->cancel);
    g_free(checker->host);
    g_free(checker);
}

static void task_free(gpointer data)
{
    Task *task = data;
    if (task->check)
        port_check_unref(task->check);
    checker_unref(task->checker);
    g_free(task);
}

static gboolean deliver_on_main(gpointer data)
{
    Task *task = data;
    /* Cancelling also happens on the main thread, so this cannot race. */
    if (!g_cancellable_is_cancelled(task->checker->cancel))
        task->checker->on_check(task->check, task->checker->user);
    return G_SOURCE_REMOVE;
}

/* Takes over the reference to check. */
static void deliver(Checker *checker, PortCheck *check)
{
    Task *task = task_new(checker, check->port);
    task->check = check;
    g_idle_add_full(G_PRIORITY_DEFAULT, deliver_on_main, task, task_free);
}

static void look_up(gpointer data, gpointer unused)
{
    (void)unused;
    Task *task = data;
    Checker *checker = task->checker;
    if (!g_cancellable_is_cancelled(checker->cancel)) {
        PortCheck *check = port_check_new(task->port, &task->service, CHECK_DONE);
        GError *error = NULL;
        for (int i = 0; i < task->service.n_software && !error; i++)
            nvd_add_flaws(&check->flaws, &task->service.software[i], checker->cancel, &error);
        if (error) {
            /* A partial list could pass for a complete one. */
            flaws_clear(&check->flaws);
            check->state = CHECK_FAILED;
            check->error = g_strdup(error->message);
            g_error_free(error);
        }
        flaws_sort(&check->flaws);
        deliver(checker, check);
    }
    task_free(task);
}

static gboolean can_look_up(const Service *service)
{
    char cpe[160];
    for (int i = 0; i < service->n_software; i++)
        if (software_cpe(&service->software[i], 0, cpe, sizeof cpe))
            return TRUE;
    return FALSE;
}

static void probe(gpointer data, gpointer lookups)
{
    Task *task = data;
    Checker *checker = task->checker;
    if (!g_cancellable_is_cancelled(checker->cancel)) {
        Service service;
        service_probe(&checker->target, task->port, checker->host, checker->cancel, &service);
        gboolean known = can_look_up(&service);
        deliver(checker, port_check_new(task->port, &service,
                                        known ? CHECK_LOOKING_UP : CHECK_NO_VERSION));
        if (known) {
            Task *next = task_new(checker, task->port);
            next->service = service;
            g_thread_pool_push(lookups, next, NULL);
        }
    }
    task_free(task);
}

/* ---- Checker ---- */

Checker *checker_new(const ScanTarget *target, const char *host, CheckerFn on_check,
                     gpointer user)
{
    Checker *checker = g_new0(Checker, 1);
    g_atomic_ref_count_init(&checker->refs);
    checker->cancel = g_cancellable_new();
    checker->target = *target;
    checker->host = g_strdup(host);
    checker->on_check = on_check;
    checker->user = user;
    return checker;
}

void checker_add(Checker *checker, guint16 port)
{
    /* Shared by all checkers and kept until the program ends. Lookups have one
     * thread, because the database limits how often it may be asked. */
    static GThreadPool *probes, *lookups;
    if (!probes) {
        lookups = g_thread_pool_new(look_up, NULL, 1, FALSE, NULL);
        probes = g_thread_pool_new(probe, lookups, PROBE_THREADS, FALSE, NULL);
    }
    g_thread_pool_push(probes, task_new(checker, port), NULL);
}

void checker_cancel(Checker *checker)
{
    g_cancellable_cancel(checker->cancel);
    checker_unref(checker);
}
