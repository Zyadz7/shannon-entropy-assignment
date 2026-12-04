#include "detector.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <dirent.h>
#include <string.h>

/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    // Count frequency of each byte
    for (size_t i = 0; i < len; i++) {
        freq[buf[i]]++;
    }

    double entropy = 0.0;

    // Calculate Shannon entropy
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
} 



int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) == -1)
        return -1;

    if (!S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

    if (fd == -1)
        return -1;

    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t max_size = 1024 * 1024;
    uint8_t *buffer = malloc(max_size);

    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < max_size) {
        ssize_t bytes_read = read(fd, buffer + total, max_size - total);

        if (bytes_read == 0)
            break;

        if (bytes_read < 0) {
            if (errno == EINTR)
                continue;

            free(buffer);
            close(fd);
            return -1;
        }

        total += (size_t)bytes_read;
    }

    close(fd);

    if (total == 0) {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    return entropy >= threshold ? 1 : 0;
}






size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *dp = opendir(dir);

    if (dp == NULL)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    while ((entry = readdir(dp)) != NULL && count < max) {

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);
        int needs_slash = (dir[dir_len - 1] != '/');

        size_t path_len = dir_len + needs_slash + name_len + 1;

        char *full_path = malloc(path_len);

        if (full_path == NULL)
            break;

        snprintf(full_path, path_len, "%s%s%s",
                 dir, needs_slash ? "/" : "", entry->d_name);

        struct stat st;

        if (lstat(full_path, &st) == 0 && S_ISREG(st.st_mode)) {

            if (looks_encrypted(full_path, threshold) == 1) {
                flagged[count] = full_path;
                count++;
            } else {
                free(full_path);
            }

        } else {
            free(full_path);
        }
    }

    closedir(dp);

    return count;
}
