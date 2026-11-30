/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <mach/mach_types.h>

extern kern_return_t _start (kmod_info_t *ki, void *data);
extern kern_return_t _stop (kmod_info_t *ki, void *data);
extern kern_return_t AcMemVfsKmodStart (kmod_info_t *ki, void *data);
extern kern_return_t AcMemVfsKmodStop (kmod_info_t *ki, void *data);

__attribute__ ((visibility ("default"))) KMOD_EXPLICIT_DECL (com.a64core.driver.AcMemVfs, "1.0.0", _start, _stop)

  __private_extern__ kmod_start_func_t *_realmain   = AcMemVfsKmodStart;
__private_extern__ kmod_stop_func_t *_antimain      = AcMemVfsKmodStop;
__private_extern__ int               _kext_apple_cc = __APPLE_CC__;
