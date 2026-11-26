/*
 * libFuzzer target: the attested-model loader's parser (apps/anchor-infer).
 * A model file is untrusted until it is measured and checked; whatever its
 * bytes, the parser must reject it cleanly or produce a network whose
 * inference stays in bounds.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "anm_model.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    anm_model_t m;
    float in[ANM_MAX_DIM];

    if (anm_parse(&m, data, size) != 0)
        return 0;
    for (uint32_t i = 0; i < m.n_in; i++)
        in[i] = (float)i / 7.0f - 1.0f;
    uint32_t k = anm_classify(&m, in);
    if (k >= m.n_out && k != UINT32_MAX)
        __builtin_trap();
    anm_free(&m);
    return 0;
}
