/* ouroboros/export.h — Portable symbol visibility macro for shared/static builds. */
#ifndef OUROBOROS_EXPORT_H
#define OUROBOROS_EXPORT_H 1

#if defined(OURO_SHARED_LIB)
#  if defined(_WIN32) || defined(__CYGWIN__)
#    if defined(OURO_BUILDING_LIB)
#      define OURO_API __declspec(dllexport)
#    else
#      define OURO_API __declspec(dllimport)
#    endif
#  elif defined(__GNUC__) || defined(__clang__)
#    define OURO_API __attribute__((visibility("default")))
#  else
#    define OURO_API
#  endif
#else
#  define OURO_API
#endif

#endif /* OUROBOROS_EXPORT_H */
