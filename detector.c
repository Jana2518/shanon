#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SAMPLE_SIZE ((size_t)1024 * 1024)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    size_t counts[256] = {0};
    double entropy = 0.0;

    if (buf == NULL || len == 0)
        return 0.0;

    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    for (size_t i = 0; i < 256; i++) {
        if (counts[i] != 0) {
            double probability = (double)counts[i] / (double)len;
            entropy -= probability * log2(probability);
        }
    }

    return entropy;
}

/* Open path without following symlinks, require a regular file, and
 * compute the entropy of its first SAMPLE_SIZE bytes. On success returns
 * 0 and fills *entropy, *length (bytes sampled) and *st. Returns -1 on
 * any error (cannot open, symlink, not a regular file, read error). */
static int sample_file(const char *path, double *entropy, size_t *length,
                       struct stat *st)
{
    uint8_t *sample;
    size_t got = 0;
    int fd;
    int result = -1;

    if (path == NULL)
        return -1;

    /* O_NONBLOCK so opening a FIFO cannot hang; S_ISREG rejects it. */
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode))
        goto done;

    sample = malloc(SAMPLE_SIZE);
    if (sample == NULL)
        goto done;

    while (got < SAMPLE_SIZE) {
        ssize_t bytes_read = read(fd, sample + got, SAMPLE_SIZE - got);

        if (bytes_read > 0) {
            got += (size_t)bytes_read;
        } else if (bytes_read == 0) {
            break;
        } else if (errno != EINTR) {
            free(sample);
            goto done;
        }
    }

    *entropy = shannon_entropy(sample, got);
    *length = got;
    free(sample);
    result = 0;

done:
    close(fd);
    return result;
}

int looks_encrypted(const char *path, double threshold)
{
    struct stat st;
    double entropy;
    size_t length;

    if (sample_file(path, &entropy, &length, &st) != 0)
        return -1;
    if (length == 0)
        return 0;
    return entropy >= threshold ? 1 : 0;
}

/* Return a malloc'd "dir/name", or NULL on overflow / out of memory. */
static char *join_path(const char *dir, size_t dir_length, const char *name)
{
    int needs_separator = dir_length != 0 && dir[dir_length - 1] != '/';
    size_t name_length = strlen(name);
    size_t path_length;
    char *path;

    if (dir_length > SIZE_MAX - name_length - (size_t)needs_separator - 1)
        return NULL;
    path_length = dir_length + (size_t)needs_separator + name_length + 1;
    path = malloc(path_length);
    if (path == NULL)
        return NULL;

    memcpy(path, dir, dir_length);
    if (needs_separator)
        path[dir_length] = '/';
    memcpy(path + dir_length + (size_t)needs_separator, name, name_length + 1);
    return path;
}

static int is_dot_entry(const char *name)
{
    return strcmp(name, ".") == 0 || strcmp(name, "..") == 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    DIR *directory;
    struct dirent *entry;
    size_t count = 0;
    size_t dir_length;

    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    directory = opendir(dir);
    if (directory == NULL)
        return 0;

    dir_length = strlen(dir);

    while (count < max && (entry = readdir(directory)) != NULL) {
        char *path;

        if (is_dot_entry(entry->d_name))
            continue;

        path = join_path(dir, dir_length, entry->d_name);
        if (path == NULL)
            break;

        if (looks_encrypted(path, threshold) == 1)
            flagged[count++] = path;
        else
            free(path);
    }

    closedir(directory);
    return count;
}

/* ===================================================================
 * Bonus: burst detection.
 *
 * A single high-entropy file proves nothing (zip, jpeg, mp4 are all
 * near 8). What gives ransomware away is *change*: many files that used
 * to be low entropy become high entropy within a short time. So the
 * tracker remembers each file's entropy between scans and records a
 * "transition" whenever one goes from below `low` to at or above `high`.
 * If at least `min_files` transitions fall inside any window of
 * `window_seconds`, the directory is flagged.
 *
 * Usage: create a tracker, call burst_tracker_scan() on the same
 * directory periodically (e.g. every few seconds), free it at the end.
 * The first scan only records a baseline.
 *
 * Design notes:
 *  - Same rules as scan_dir: regular files directly inside dir only,
 *    never follow symlinks (O_NOFOLLOW + S_ISREG via sample_file).
 *  - Files are matched across scans by (st_dev, st_ino) first, then by
 *    name. Inode matching follows in-place encryption followed by a
 *    rename (report.doc -> report.doc.locked); name matching follows
 *    "write a new file, rename it over the original".
 *  - Ransomware that writes an encrypted copy under a new name and
 *    deletes the original leaves no file to match. To catch that, each
 *    scan pairs vanished low-entropy files with newly appeared
 *    high-entropy files and counts each pair as a transition.
 *  - Transition time is the file's st_ctime, not st_mtime: mtime can be
 *    set to anything by the file's owner with utimes(), but ctime is
 *    set by the kernel on every change and cannot be backdated.
 *  - At the start of each scan, transitions from earlier scans that are
 *    older than one window (measured from now) are dropped, so an alert
 *    stops repeating once the burst is over and memory stays bounded.
 * =================================================================== */

typedef struct burst_tracker burst_tracker;

burst_tracker *burst_tracker_new(double low, double high,
                                 double window_seconds, size_t min_files);
int burst_tracker_scan(burst_tracker *tracker, const char *dir);
void burst_tracker_free(burst_tracker *tracker);

typedef struct {
    char *name;         /* entry name inside the directory */
    dev_t dev;
    ino_t ino;
    double entropy;
    time_t ctime;
    int seen;           /* present in the current scan */
    int fresh;          /* first appeared in the current scan */
} burst_entry;

struct burst_tracker {
    double low;
    double high;
    double window;
    size_t min_files;

    burst_entry *entries;
    size_t n_entries;
    size_t cap_entries;

    time_t *events;     /* times of low -> high transitions */
    size_t n_events;
    size_t cap_events;
};

/* Grow *array (element size elem) so it can hold at least need items. */
static int ensure_capacity(void **array, size_t *cap, size_t need, size_t elem)
{
    size_t new_cap;
    void *grown;

    if (need <= *cap)
        return 0;
    new_cap = *cap ? *cap : 16;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2)
            return -1;
        new_cap *= 2;
    }
    if (new_cap > SIZE_MAX / elem)
        return -1;
    grown = realloc(*array, new_cap * elem);
    if (grown == NULL)
        return -1;
    *array = grown;
    *cap = new_cap;
    return 0;
}

static int add_event(burst_tracker *t, time_t when)
{
    void *events = t->events;

    if (ensure_capacity(&events, &t->cap_events, t->n_events + 1,
                        sizeof *t->events) != 0)
        return -1;
    t->events = events;
    t->events[t->n_events++] = when;
    return 0;
}

static burst_entry *find_entry(burst_tracker *t, const struct stat *st,
                               const char *name)
{
    /* Inode match first; skip entries already claimed in this scan. */
    for (size_t i = 0; i < t->n_entries; i++) {
        burst_entry *e = &t->entries[i];
        if (!e->seen && e->dev == st->st_dev && e->ino == st->st_ino)
            return e;
    }
    for (size_t i = 0; i < t->n_entries; i++) {
        burst_entry *e = &t->entries[i];
        if (!e->seen && strcmp(e->name, name) == 0)
            return e;
    }
    return NULL;
}

static int compare_time(const void *a, const void *b)
{
    time_t x = *(const time_t *)a;
    time_t y = *(const time_t *)b;
    return (x > y) - (x < y);
}

burst_tracker *burst_tracker_new(double low, double high,
                                 double window_seconds, size_t min_files)
{
    burst_tracker *t;

    if (!(low >= 0.0 && low < high && high <= 8.0) ||
        !(window_seconds >= 0.0) || min_files == 0)
        return NULL;

    t = calloc(1, sizeof *t);
    if (t == NULL)
        return NULL;
    t->low = low;
    t->high = high;
    t->window = window_seconds;
    t->min_files = min_files;
    return t;
}

void burst_tracker_free(burst_tracker *t)
{
    if (t == NULL)
        return;
    for (size_t i = 0; i < t->n_entries; i++)
        free(t->entries[i].name);
    free(t->entries);
    free(t->events);
    free(t);
}

/* Scan dir once and update the tracker.
 * Returns 1 if a burst is detected (at least min_files low -> high
 * transitions inside one window), 0 if not, -1 on error (bad arguments,
 * dir cannot be opened, out of memory). Always pass the same dir to the
 * same tracker. */
int burst_tracker_scan(burst_tracker *t, const char *dir)
{
    DIR *directory;
    struct dirent *entry;
    size_t dir_length;
    size_t vanished_low = 0;
    size_t fresh_high = 0;
    size_t kept;
    size_t best;
    time_t now;
    int status = 0;

    if (t == NULL || dir == NULL)
        return -1;

    directory = opendir(dir);
    if (directory == NULL)
        return -1;
    dir_length = strlen(dir);

    /* Drop transitions from earlier scans that are now older than one
     * window. Transitions found in this scan are always counted, even
     * if the scan interval is longer than the window. */
    now = time(NULL);
    kept = 0;
    for (size_t i = 0; i < t->n_events; i++) {
        if (difftime(now, t->events[i]) <= t->window)
            t->events[kept++] = t->events[i];
    }
    t->n_events = kept;

    for (size_t i = 0; i < t->n_entries; i++) {
        t->entries[i].seen = 0;
        t->entries[i].fresh = 0;
    }

    while ((entry = readdir(directory)) != NULL) {
        struct stat st;
        double entropy;
        size_t length;
        burst_entry *e;
        char *path;

        if (is_dot_entry(entry->d_name))
            continue;

        path = join_path(dir, dir_length, entry->d_name);
        if (path == NULL) {
            status = -1;
            break;
        }
        if (sample_file(path, &entropy, &length, &st) != 0) {
            free(path);     /* symlink, subdir, unreadable: ignore */
            continue;
        }
        free(path);

        e = find_entry(t, &st, entry->d_name);
        if (e != NULL) {
            if (e->entropy < t->low && entropy >= t->high &&
                add_event(t, st.st_ctime) != 0) {
                status = -1;
                break;
            }
            if (strcmp(e->name, entry->d_name) != 0) {
                char *name = strdup(entry->d_name);
                if (name == NULL) {
                    status = -1;
                    break;
                }
                free(e->name);
                e->name = name;
            }
        } else {
            void *entries = t->entries;
            char *name = strdup(entry->d_name);

            if (name == NULL ||
                ensure_capacity(&entries, &t->cap_entries, t->n_entries + 1,
                                sizeof *t->entries) != 0) {
                free(name);
                status = -1;
                break;
            }
            t->entries = entries;
            e = &t->entries[t->n_entries++];
            e->name = name;
            e->fresh = 1;
        }
        e->dev = st.st_dev;
        e->ino = st.st_ino;
        e->entropy = entropy;
        e->ctime = st.st_ctime;
        e->seen = 1;
    }
    closedir(directory);
    if (status != 0)
        return -1;

    /* Pair vanished low-entropy files with fresh high-entropy files:
     * "encrypt to a new name, delete the original". */
    for (size_t i = 0; i < t->n_entries; i++) {
        const burst_entry *e = &t->entries[i];
        if (!e->seen && e->entropy < t->low)
            vanished_low++;
        else if (e->fresh && e->entropy >= t->high)
            fresh_high++;
    }
    for (size_t i = 0; i < t->n_entries && vanished_low && fresh_high; i++) {
        const burst_entry *e = &t->entries[i];
        if (e->fresh && e->entropy >= t->high) {
            if (add_event(t, e->ctime) != 0)
                return -1;
            vanished_low--;
            fresh_high--;
        }
    }

    /* Forget files that no longer exist. */
    kept = 0;
    for (size_t i = 0; i < t->n_entries; i++) {
        if (t->entries[i].seen)
            t->entries[kept++] = t->entries[i];
        else
            free(t->entries[i].name);
    }
    t->n_entries = kept;

    if (t->n_events == 0)
        return 0;

    /* Largest number of transitions inside any window (two pointers
     * over the sorted times). */
    qsort(t->events, t->n_events, sizeof *t->events, compare_time);
    best = 0;
    for (size_t lo = 0, hi = 0; hi < t->n_events; hi++) {
        while (difftime(t->events[hi], t->events[lo]) > t->window)
            lo++;
        if (hi - lo + 1 > best)
            best = hi - lo + 1;
    }

    return best >= t->min_files ? 1 : 0;
}
