/* SPDX-License-Identifier: BSD-3-Clause */
/* shim (ours): ieee1905d loads extensions with dlopen("<path>/map.so") + dlsym("map").
 * Static musl has no dynamic loader, so resolve built-in modules from a table instead. */
#include <string.h>
#include <stddef.h>
extern char map;			/* struct i1905_extmodule map (extensions/map/map.c) */
static const struct { const char *so, *sym; void *addr; } builtin[] = {
	{ "map.so", "map", &map },
};
static int last;
void *dlopen(const char *path, int flags)
{
	const char *b = path ? strrchr(path, '/') : NULL;
	(void)flags;
	b = b ? b + 1 : path;
	for (size_t i = 0; b && i < sizeof(builtin) / sizeof(builtin[0]); i++)
		if (!strcmp(b, builtin[i].so))
			return (void *)&builtin[i];
	last = 1;
	return NULL;
}
void *dlsym(void *h, const char *sym)
{
	for (size_t i = 0; i < sizeof(builtin) / sizeof(builtin[0]); i++)
		if (h == &builtin[i] && !strcmp(sym, builtin[i].sym))
			return builtin[i].addr;
	return NULL;
}
int dlclose(void *h) { (void)h; return 0; }
char *dlerror(void) { if (!last) return NULL; last = 0; return (char *)"built-in module not found"; }
/* on 32-bit musl >= 1.2, <dlfcn.h> redirects dlsym() to __dlsym_time64, so callers
 * compiled against it never reached the dlsym above and got musl's static stub ("Symbol 'map' not found"). */
void *__dlsym_time64(void *h, const char *sym) { return dlsym(h, sym); }
