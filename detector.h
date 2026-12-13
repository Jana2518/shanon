#ifndef DETECTOR_H
#define DETECTOR_H

#include <stddef.h>
#include <stdint.h>

/* Shannon entropy of buf in bits per byte (0.0 to 8.0).
 * Returns 0.0 if buf is NULL or len is 0. */
double shannon_entropy(const uint8_t *buf, size_t len);

/* Entropy of the first 1 MiB of the file at path.
 * Returns 1 if entropy >= threshold, 0 if below (an empty file is 0),
 * -1 on error (cannot open, not a regular file, or a symlink). */
int looks_encrypted(const char *path, double threshold);

/* Scan the regular files directly inside dir (not recursive, never
 * follow symlinks). For each file where looks_encrypted() returns 1,
 * store a malloc'd copy of its full path in flagged[]. Never write
 * more than max entries. Returns the number stored (0 if dir cannot
 * be opened). The caller frees each stored string. */
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max);

#endif
