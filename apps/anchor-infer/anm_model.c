/*
 * Anchor - parser and inference for the attested-model demo's network.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "anm_model.h"

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int anm_parse(anm_model_t *m, const uint8_t *buf, size_t len)
{
    memset(m, 0, sizeof *m);
    if (!buf || len < 16 || len > ANM_MAX_SIZE || memcmp(buf, "ANM1", 4) != 0)
        return -1;
    uint32_t in = le32(buf + 4), hid = le32(buf + 8), out = le32(buf + 12);
    if (in < 1 || in > ANM_MAX_DIM || hid < 1 || hid > ANM_MAX_DIM || out < 1 || out > ANM_MAX_DIM)
        return -1;
    size_t count = (size_t)hid * in + hid + (size_t)out * hid + out;
    if (len != 16 + 4 * count)
        return -1;
    float *w = malloc(count * sizeof *w);
    if (!w)
        return -1;
    for (size_t i = 0; i < count; i++) {
        uint32_t bits = le32(buf + 16 + 4 * i);
        memcpy(&w[i], &bits, sizeof bits);
        if (!isfinite(w[i])) {
            free(w);
            return -1;
        }
    }
    m->n_in = in;
    m->n_hidden = hid;
    m->n_out = out;
    m->store = w;
    m->w1 = w;
    m->b1 = m->w1 + (size_t)hid * in;
    m->w2 = m->b1 + hid;
    m->b2 = m->w2 + (size_t)out * hid;
    return 0;
}

void anm_free(anm_model_t *m)
{
    free(m->store);
    memset(m, 0, sizeof *m);
}

uint32_t anm_classify(const anm_model_t *m, const float *in)
{
    float h[ANM_MAX_DIM], best = 0;
    uint32_t arg = 0;

    for (uint32_t j = 0; j < m->n_hidden; j++) {
        float s = m->b1[j];
        for (uint32_t i = 0; i < m->n_in; i++)
            s += m->w1[(size_t)j * m->n_in + i] * in[i];
        h[j] = s > 0 ? s : 0;
    }
    for (uint32_t k = 0; k < m->n_out; k++) {
        float s = m->b2[k];
        for (uint32_t j = 0; j < m->n_hidden; j++)
            s += m->w2[(size_t)k * m->n_hidden + j] * h[j];
        if (!isfinite(s))
            return UINT32_MAX;          /* no decision: the caller fails safe */
        if (k == 0 || s > best) {
            best = s;
            arg = k;
        }
    }
    return arg;
}
