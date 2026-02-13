#pragma once

/* Shared debug level helper so Falco modules can stay agnostic of DPU flags */

#ifndef FALCO_REGEX_DEBUG_LEVEL
#ifdef DPU_REGEX_DEBUG
#define FALCO_REGEX_DEBUG_LEVEL DPU_REGEX_DEBUG
#else
#define FALCO_REGEX_DEBUG_LEVEL 0
#endif
#endif

#define FALCO_DEBUG_ENABLED(level) (FALCO_REGEX_DEBUG_LEVEL >= (level))
