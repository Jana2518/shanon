#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "../detector.h"

static int total = 0, failed = 0;
#define CHECK(name, cond) do { total++; \
    if (cond) printf("PASS %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failed++; } \
} while (0)
#define NEAR(a, b, eps) (fabs((a) - (b)) < (eps))

static void fill_random(uint8_t *buf, size_t len, uint64_t seed)
{
    uint64_t x = seed ? seed : 88172645463325252ULL;   /* xorshift64 */
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        buf[i] = (uint8_t)(x >> 24);
    }
}

static void write_file(const char *dir, const char *name,
                       const void *data, size_t len, char *out, size_t outsz)
{
    snprintf(out, outsz, "%s/%s", dir, name);
    FILE *f = fopen(out, "wb");
    if (!f) { perror("fopen"); exit(2); }
    if (len) fwrite(data, 1, len, f);
    fclose(f);
}

static void test_entropy(void)
{
    uint8_t zeros[1024] = {0};
    CHECK("entropy: all zeros is 0", NEAR(shannon_entropy(zeros, sizeof zeros), 0.0, 1e-9));

    uint8_t all[256 * 4];
    for (size_t i = 0; i < sizeof all; i++) all[i] = (uint8_t)(i % 256);
    CHECK("entropy: uniform bytes is 8", NEAR(shannon_entropy(all, sizeof all), 8.0, 1e-9));

    uint8_t two[1000];
    for (size_t i = 0; i < sizeof two; i++) two[i] = (i % 2) ? 'A' : 'B';
    CHECK("entropy: two equal symbols is 1", NEAR(shannon_entropy(two, sizeof two), 1.0, 1e-9));

    uint8_t skew[400];
    memset(skew, 'A', 300); memset(skew + 300, 'B', 100);
    CHECK("entropy: 75/25 split", NEAR(shannon_entropy(skew, sizeof skew), 0.811278, 1e-5));

    CHECK("entropy: NULL buffer is 0", shannon_entropy(NULL, 10) == 0.0);
    CHECK("entropy: zero length is 0", shannon_entropy(zeros, 0) == 0.0);

    const char *s = "The quick brown fox jumps over the lazy dog while the "
                    "operating system quietly enforces its security policy. ";
    size_t sl = strlen(s);
    uint8_t text[4096];
    for (size_t i = 0; i < sizeof text; i++) text[i] = (uint8_t)s[i % sl];
    double te = shannon_entropy(text, sizeof text);
    CHECK("entropy: English text is 3.5 to 5.5", te > 3.5 && te < 5.5);

    static uint8_t rnd[65536];
    fill_random(rnd, sizeof rnd, 12345);
    CHECK("entropy: random data above 7.9", shannon_entropy(rnd, sizeof rnd) > 7.9);
}

static void test_files(const char *tmp)
{
    char p[512];
    static uint8_t rnd[8192];
    fill_random(rnd, sizeof rnd, 99);
    write_file(tmp, "enc.bin", rnd, sizeof rnd, p, sizeof p);
    char enc[512]; strcpy(enc, p);
    write_file(tmp, "empty.dat", NULL, 0, p, sizeof p);
    char empty[512]; strcpy(empty, p);
    uint8_t txt[2048]; memset(txt, 'a', sizeof txt);
    write_file(tmp, "text.txt", txt, sizeof txt, p, sizeof p);
    char text[512]; strcpy(text, p);
    char missing[512]; snprintf(missing, sizeof missing, "%s/nope", tmp);
    char link[512]; snprintf(link, sizeof link, "%s/link.bin", tmp);
    if (symlink(enc, link) != 0) { perror("symlink"); exit(2); }

    CHECK("file: random file is encrypted", looks_encrypted(enc, 7.0) == 1);
    CHECK("file: text file is not", looks_encrypted(text, 7.0) == 0);
    CHECK("file: empty file is 0", looks_encrypted(empty, 7.0) == 0);
    CHECK("file: missing file is -1", looks_encrypted(missing, 7.0) == -1);
    CHECK("file: symlink is -1", looks_encrypted(link, 7.0) == -1);
    CHECK("file: directory is -1", looks_encrypted(tmp, 7.0) == -1);
}

static void test_scan(const char *tmp)
{
    static uint8_t rnd[8192];
    char p[512];
    fill_random(rnd, sizeof rnd, 7);
    write_file(tmp, "enc2.bin", rnd, sizeof rnd, p, sizeof p);
    char sub[512]; snprintf(sub, sizeof sub, "%s/sub", tmp);
    mkdir(sub, 0700);
    write_file(sub, "nested.bin", rnd, sizeof rnd, p, sizeof p);

    char **flagged = malloc(16 * sizeof *flagged);
    size_t n = scan_dir(tmp, 7.0, flagged, 16);
    CHECK("scan: flags exactly the 2 regular encrypted files "
          "(skips text, empty, symlink, subdir)", n == 2);
    int ok = (n == 2);
    for (size_t i = 0; i < n && ok; i++)
        ok = strstr(flagged[i], "enc.bin") || strstr(flagged[i], "enc2.bin");
    CHECK("scan: flagged paths are the right files", ok);
    for (size_t i = 0; i < n; i++) free(flagged[i]);
    free(flagged);

    char **one = malloc(1 * sizeof *one);          /* ASan catches overruns */
    size_t m = scan_dir(tmp, 7.0, one, 1);
    CHECK("scan: respects max", m == 1);
    for (size_t i = 0; i < m; i++) free(one[i]);
    free(one);

    char *none[1];
    CHECK("scan: bad directory returns 0", scan_dir("/no/such/dir", 7.0, none, 1) == 0);
}

int main(void)
{
    char tmp[] = "/tmp/entropyXXXXXX";
    if (!mkdtemp(tmp)) { perror("mkdtemp"); return 2; }
    test_entropy();
    test_files(tmp);
    test_scan(tmp);
    char cmd[600]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", tmp);
    if (system(cmd) != 0) fprintf(stderr, "cleanup failed\n");
    printf("\n%d/%d tests passed\n", total - failed, total);
    return failed ? 1 : 0;
}
