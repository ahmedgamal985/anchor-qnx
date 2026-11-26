/*
 * Anchor - the attested-model demo's network: a two-layer perceptron
 * (inputs -> ReLU hidden layer -> outputs) stored in the "ANM1" format that
 * tools/train-model.py writes. The parser trusts nothing in the file.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_ANM_MODEL_H
#define ANCHOR_ANM_MODEL_H

#include <stddef.h>
#include <stdint.h>

#define ANM_MAX_DIM  256
#define ANM_MAX_SIZE (1u << 20)

typedef struct anm_model {
    uint32_t n_in, n_hidden, n_out;
    const float *w1, *b1, *w2, *b2;   /* point into the caller's aligned copy */
    float *store;                     /* owned copy of the weights */
} anm_model_t;

/*
 * Parses buf (len bytes). Checks the magic, every dimension (1..ANM_MAX_DIM),
 * that the size is exact, and that every weight is finite. 0 on success.
 */
int anm_parse(anm_model_t *m, const uint8_t *buf, size_t len);
void anm_free(anm_model_t *m);

/* Runs the network on in[n_in]; returns the index of the largest output, or
 * UINT32_MAX if an output is not a finite number (the caller must fail safe). */
uint32_t anm_classify(const anm_model_t *m, const float *in);

#endif
