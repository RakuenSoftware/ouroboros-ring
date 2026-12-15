/*
 * ouroboros/codec/semver.h — Dependency-free semantic version parsing,
 * comparison, and safe version-string validation.
 */
#ifndef OUROBOROS_CODEC_SEMVER_H
#define OUROBOROS_CODEC_SEMVER_H

#ifdef __cplusplus
extern "C" {
#endif

/* Parse up to 3 dot-separated numeric components from a version string,
 * skipping an optional leading 'v'/'V' and stopping at '-' or any non-digit/dot. */
void ouro_semver_parse(const char *s, long out[3]);

/* Compare two semantic version strings (-1 if a < b, 0 if equal, 1 if a > b). */
int ouro_semver_compare(const char *a, const char *b);

/* Return 1 if s starts with an optional 'v'/'V' followed by a numeric digit. */
int ouro_semver_is_semver(const char *s);

/* Return 1 if s is non-empty and contains only [A-Za-z0-9._-]. */
int ouro_semver_is_safe(const char *s);

#ifdef __cplusplus
}
#endif

#endif /* OUROBOROS_CODEC_SEMVER_H */
