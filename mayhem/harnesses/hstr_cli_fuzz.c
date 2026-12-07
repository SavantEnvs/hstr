/*
 * hstr_cli_fuzz.c - file-input fuzz targets that drive hstr's real CLI entry point, hstr_main().
 *
 * hstr_main() always ends in exit(), so these are file-input targets (argv[1] = input file), not
 * libFuzzer harnesses: one process per input, nothing carried between inputs.
 *
 * Every mode gives hstr a private, freshly created $HOME (under $TMPDIR) holding the files the user
 * would normally own and an attacker could plant: the shell history file ($HSTR_HISTFILE),
 * ~/.hstr_favorites and ~/.hstr_blacklist. The directory is removed again by an atexit() handler.
 *
 * The compile-time HSTR_FUZZ_MODE picks the surface:
 *   1 ZSH_HISTORY  input = a zsh history file; `hstr -n` (zsh extended-history prefix parsing,
 *                  zsh unmetafy, ranking, radix sort, non-interactive listing)
 *   2 BASH_SEARCH  byte 0 = HSTR_CONFIG option bits, then the search pattern up to the first '\n',
 *                  then a bash history file (#timestamp lines); `hstr -n <pattern>` (regexp /
 *                  keywords / substring matching, case sensitivity, raw/ranked views, big keys)
 *   3 FAVORITES    byte 0 = mode bits, then ~/.hstr_favorites up to the first NUL byte, then
 *                  ~/.hstr_blacklist; `hstr -n` in the favorites view, or `hstr -b`
 *   4 TUI          byte 0 = HSTR_CONFIG option bits, then a history file up to the first NUL byte,
 *                  then keystrokes typed into the interactive curses UI on a pseudo terminal
 *
 * Environment mocking: hstr decides bash vs zsh from the *parent* process name
 * (/proc/<getppid()>/comm). To make that a property of the target rather than of whatever launches
 * it, this file provides getppid() returning our own pid and names our own process after the shell
 * (prctl PR_SET_NAME), so /proc/<pid>/comm reads "zsh" or "bash".
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>

#include "hstr.h"

#ifndef HSTR_FUZZ_MODE
#error "define HSTR_FUZZ_MODE"
#endif

#define MODE_ZSH_HISTORY 1
#define MODE_BASH_SEARCH 2
#define MODE_FAVORITES 3
#define MODE_TUI 4

static char home_dir[4096];

/* The parent-shell mock described above. */
pid_t getppid(void)
{
    return getpid();
}

static void cleanup_home(void)
{
    if(!home_dir[0]) {
        return;
    }
    DIR* d = opendir(home_dir);
    if(d) {
        struct dirent* e;
        char path[8192];
        while((e = readdir(d)) != NULL) {
            if(!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) {
                continue;
            }
            snprintf(path, sizeof(path), "%s/%s", home_dir, e->d_name);
            unlink(path);
        }
        closedir(d);
    }
    rmdir(home_dir);
    home_dir[0] = 0;
}

static void write_home_file(const char* name, const unsigned char* data, size_t len)
{
    char path[8192];
    snprintf(path, sizeof(path), "%s/%s", home_dir, name);
    FILE* f = fopen(path, "wb");
    if(!f) {
        perror(path);
        exit(2);
    }
    if(len && fwrite(data, 1, len, f) != len) {
        perror(path);
        exit(2);
    }
    fclose(f);
}

static unsigned char* read_input(const char* path, size_t* len)
{
    FILE* f = fopen(path, "rb");
    if(!f) {
        perror(path);
        exit(2);
    }
    size_t cap = 4096, n = 0;
    unsigned char* buf = malloc(cap);
    for(;;) {
        if(n == cap) {
            cap *= 2;
            buf = realloc(buf, cap);
        }
        size_t r = fread(buf + n, 1, cap - n, f);
        if(r == 0) {
            break;
        }
        n += r;
    }
    fclose(f);
    *len = n;
    return buf;
}

static void setup_home(const char* shell)
{
    const char* tmp = getenv("TMPDIR");
    if(!tmp || !*tmp) {
        tmp = "/tmp";
    }
    snprintf(home_dir, sizeof(home_dir), "%s/hstr-fuzz-XXXXXX", tmp);
    if(!mkdtemp(home_dir)) {
        perror("mkdtemp");
        exit(2);
    }
    atexit(cleanup_home);

    char hist[8192];
    snprintf(hist, sizeof(hist), "%s/history", home_dir);
    setenv("HOME", home_dir, 1);
    setenv("HSTR_HISTFILE", hist, 1);
    unsetenv("HISTFILE");
    unsetenv("HSTR_CONFIG");
    unsetenv("HSTR_PROMPT");
    unsetenv("HSTR_IS_SUBSHELL");
    setenv("HSTR_TIOCSTI", "n", 1);
    setenv("SHELL", shell, 1);
    const char* base = strrchr(shell, '/');
    prctl(PR_SET_NAME, base ? base + 1 : shell, 0, 0, 0);
}

/* Matching / view options shared by the BASH_SEARCH and TUI modes, picked by one input byte. */
static void config_from_byte(unsigned char b, char* out, size_t outlen)
{
    static const char* match[] = {"", "regexp-matching,", "keywords-matching,", "substring-matching,"};
    static const char* bigkeys[] = {"", "big-keys-skip,", "big-keys-floor,", "big-keys-exit,"};
    snprintf(out, outlen, "%s%s%s%s%s%sblacklist", match[b & 3], (b & 4) ? "case-sensitive," : "",
             (b & 8) ? "raw-history-view," : "", (b & 16) ? "duplicates," : "", bigkeys[(b >> 5) & 3],
             (b & 128) ? "prompt-bottom,hide-basic-help," : "");
}

static const unsigned char* split_at(const unsigned char* data, size_t len, unsigned char sep,
                                     size_t* first_len, size_t* rest_len)
{
    const unsigned char* p = memchr(data, sep, len);
    if(!p) {
        *first_len = len;
        *rest_len = 0;
        return data + len;
    }
    *first_len = (size_t)(p - data);
    *rest_len = len - *first_len - 1;
    return p + 1;
}

#if HSTR_FUZZ_MODE == MODE_TUI
static int pty_master = -1;

/* Keep the pty's output side drained so curses never blocks on a full buffer. */
static void* drain_pty(void* arg)
{
    (void)arg;
    char buf[4096];
    for(;;) {
        ssize_t r = read(pty_master, buf, sizeof(buf));
        if(r < 0 && errno == EINTR) {
            continue;
        }
        if(r <= 0) {
            break;
        }
    }
    return NULL;
}
#endif

int main(int argc, char** argv)
{
    if(argc < 2) {
        fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
        return 2;
    }
    size_t len;
    unsigned char* data = read_input(argv[1], &len);

#if HSTR_FUZZ_MODE == MODE_ZSH_HISTORY
    setup_home("/bin/zsh");
    write_home_file("history", data, len);
    char* hargv[] = {"hstr", "-n", NULL};
    return hstr_main(2, hargv);

#elif HSTR_FUZZ_MODE == MODE_BASH_SEARCH
    if(len < 1) {
        return 0;
    }
    setup_home("/bin/bash");
    char config[256];
    config_from_byte(data[0], config, sizeof(config));
    setenv("HSTR_CONFIG", config, 1);
    size_t plen, hlen;
    const unsigned char* hist = split_at(data + 1, len - 1, '\n', &plen, &hlen);
    char* pattern = strndup((const char*)data + 1, plen);
    write_home_file("history", hist, hlen);
    char* hargv[] = {"hstr", "-n", pattern, NULL};
    return hstr_main(plen ? 3 : 2, hargv);

#elif HSTR_FUZZ_MODE == MODE_FAVORITES
    if(len < 1) {
        return 0;
    }
    setup_home("/bin/bash");
    size_t flen, blen;
    const unsigned char* bl = split_at(data + 1, len - 1, 0, &flen, &blen);
    write_home_file(".hstr_favorites", data + 1, flen);
    write_home_file(".hstr_blacklist", bl, blen);
    /* A small fixed history: favorites and blacklist entries are matched against it. */
    static const char history[] =
        "ls -la\n#1700000000\ncd /tmp\ngit status\nmake -j8\nls -la\nssh host\nvim ~/.bashrc\n";
    write_home_file("history", (const unsigned char*)history, sizeof(history) - 1);
    if(data[0] & 1) {
        setenv("HSTR_CONFIG", "blacklist", 1);
        char* hargv[] = {"hstr", "-b", NULL};
        return hstr_main(2, hargv);
    }
    setenv("HSTR_CONFIG",
           (data[0] & 2) ? "favorites-view,blacklist,skip-favorites-comments,static-favorites"
                         : "favorites-view,blacklist",
           1);
    char* hargv[] = {"hstr", "-n", NULL};
    return hstr_main(2, hargv);

#elif HSTR_FUZZ_MODE == MODE_TUI
    if(len < 1) {
        return 0;
    }
    setup_home("/bin/bash");
    char config[256];
    config_from_byte(data[0], config, sizeof(config));
    setenv("HSTR_CONFIG", config, 1);
    setenv("TERM", "xterm", 1);
    setenv("ESCDELAY", "1", 1);
    size_t hlen, klen;
    const unsigned char* keys = split_at(data + 1, len - 1, 0, &hlen, &klen);
    write_home_file("history", data + 1, hlen);

    /* The pty's input queue holds a few KB in non-canonical mode; keep the keystrokes well below. */
    if(klen > 2048) {
        klen = 2048;
    }
    struct winsize ws = {.ws_row = 24, .ws_col = 80};
    /* Raw from the start, so the line discipline neither edits (^U, ^W, DEL) nor echoes the keys
       queued before curses sets its own modes. */
    struct termios raw;
    memset(&raw, 0, sizeof(raw));
    cfmakeraw(&raw);
    cfsetispeed(&raw, B38400);
    cfsetospeed(&raw, B38400);
    int slave;
    if(openpty(&pty_master, &slave, NULL, &raw, &ws) != 0) {
        perror("openpty");
        return 2;
    }
    /* stdin/stdout become the terminal; stderr stays as it is so sanitizer reports are visible. */
    if(dup2(slave, STDIN_FILENO) < 0 || dup2(slave, STDOUT_FILENO) < 0) {
        perror("dup2");
        return 2;
    }
    close(slave);
    /* Typed keys, then Ctrl-G (hstr's "cancel") so the UI always returns once they are consumed;
       several, because a confirmation prompt or a partial UTF-8 sequence can swallow one. */
    unsigned char* typed = malloc(klen + 8);
    memcpy(typed, keys, klen);
    memset(typed + klen, 7, 8);
    size_t off = 0;
    while(off < klen + 8) {
        ssize_t w = write(pty_master, typed + off, klen + 8 - off);
        if(w < 0 && errno == EINTR) {
            continue;
        }
        if(w <= 0) {
            break;
        }
        off += (size_t)w;
    }
    free(typed);
    pthread_t t;
    pthread_create(&t, NULL, drain_pty, NULL);
    char* hargv[] = {"hstr", NULL};
    return hstr_main(1, hargv);
#endif
}
