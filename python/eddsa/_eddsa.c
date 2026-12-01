#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <stdint.h>

#include "eddsa.h"


#if defined(_WIN32) || defined(__CYGWIN__)
#define PYEDDSA_MODINIT_FUNC __declspec(dllexport) PyObject *
#elif defined(__GNUC__) || defined(__clang__)
#define PYEDDSA_MODINIT_FUNC __attribute__((visibility("default"))) PyObject *
#else
#define PYEDDSA_MODINIT_FUNC PyObject *
#endif


static int
expect_len(const Py_buffer *buffer, Py_ssize_t expected, const char *name)
{
    if (buffer->len == expected) {
        return 0;
    }
    PyErr_Format(PyExc_ValueError, "%s must be exactly %zd bytes", name, expected);
    return -1;
}

static PyObject *
py_ed25519_genpub(PyObject *self, PyObject *args)
{
    Py_buffer sec;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:ed25519_genpub", &sec)) {
        return NULL;
    }
    if (expect_len(&sec, ED25519_KEY_LEN, "sec") < 0) {
        PyBuffer_Release(&sec);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, ED25519_KEY_LEN);
    if (result != NULL) {
        ed25519_genpub((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)sec.buf);
    }
    PyBuffer_Release(&sec);
    return result;
}

static PyObject *
py_ed25519_sign(PyObject *self, PyObject *args)
{
    Py_buffer sec;
    Py_buffer pub;
    Py_buffer data;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*y*:ed25519_sign", &sec, &pub, &data)) {
        return NULL;
    }
    if (expect_len(&sec, ED25519_KEY_LEN, "sec") < 0 ||
        expect_len(&pub, ED25519_KEY_LEN, "pub") < 0) {
        PyBuffer_Release(&data);
        PyBuffer_Release(&pub);
        PyBuffer_Release(&sec);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, ED25519_SIG_LEN);
    if (result != NULL) {
        ed25519_sign((uint8_t *)PyBytes_AS_STRING(result),
            (const uint8_t *)sec.buf, (const uint8_t *)pub.buf,
            (const uint8_t *)data.buf, (size_t)data.len);
    }
    PyBuffer_Release(&data);
    PyBuffer_Release(&pub);
    PyBuffer_Release(&sec);
    return result;
}

static PyObject *
py_ed25519_verify(PyObject *self, PyObject *args)
{
    Py_buffer sig;
    Py_buffer pub;
    Py_buffer data;
    bool ok;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*y*:ed25519_verify", &sig, &pub, &data)) {
        return NULL;
    }
    if (expect_len(&sig, ED25519_SIG_LEN, "sig") < 0 ||
        expect_len(&pub, ED25519_KEY_LEN, "pub") < 0) {
        PyBuffer_Release(&data);
        PyBuffer_Release(&pub);
        PyBuffer_Release(&sig);
        return NULL;
    }

    ok = ed25519_verify((const uint8_t *)sig.buf, (const uint8_t *)pub.buf,
        (const uint8_t *)data.buf, (size_t)data.len);
    PyBuffer_Release(&data);
    PyBuffer_Release(&pub);
    PyBuffer_Release(&sig);
    return PyBool_FromLong(ok);
}

static PyObject *
py_x25519_base(PyObject *self, PyObject *args)
{
    Py_buffer scalar;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:x25519_base", &scalar)) {
        return NULL;
    }
    if (expect_len(&scalar, X25519_KEY_LEN, "scalar") < 0) {
        PyBuffer_Release(&scalar);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, X25519_KEY_LEN);
    if (result != NULL) {
        x25519_base((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)scalar.buf);
    }
    PyBuffer_Release(&scalar);
    return result;
}

static PyObject *
py_x25519(PyObject *self, PyObject *args)
{
    Py_buffer scalar;
    Py_buffer point;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*:x25519", &scalar, &point)) {
        return NULL;
    }
    if (expect_len(&scalar, X25519_KEY_LEN, "scalar") < 0 ||
        expect_len(&point, X25519_KEY_LEN, "point") < 0) {
        PyBuffer_Release(&point);
        PyBuffer_Release(&scalar);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, X25519_KEY_LEN);
    if (result != NULL) {
        x25519((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)scalar.buf,
            (const uint8_t *)point.buf);
    }
    PyBuffer_Release(&point);
    PyBuffer_Release(&scalar);
    return result;
}

static PyObject *
py_pk_ed25519_to_x25519(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:pk_ed25519_to_x25519", &in)) {
        return NULL;
    }
    if (expect_len(&in, ED25519_KEY_LEN, "in") < 0) {
        PyBuffer_Release(&in);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, X25519_KEY_LEN);
    if (result != NULL) {
        pk_ed25519_to_x25519((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)in.buf);
    }
    PyBuffer_Release(&in);
    return result;
}

static PyObject *
py_sk_ed25519_to_x25519(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:sk_ed25519_to_x25519", &in)) {
        return NULL;
    }
    if (expect_len(&in, ED25519_KEY_LEN, "in") < 0) {
        PyBuffer_Release(&in);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, X25519_KEY_LEN);
    if (result != NULL) {
        sk_ed25519_to_x25519((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)in.buf);
    }
    PyBuffer_Release(&in);
    return result;
}

/*
 * Ristretto255 (RFC 9496) and scalar helpers.
 *
 * All scalar I/O is little-endian and reduced modulo
 * L = 2^252 + 27742317777372353535851937790883648493.  No Ed25519
 * clamping.  Wrong-type inputs raise TypeError (buffer protocol);
 * wrong-length inputs raise ValueError.  Group equality is determined
 * by canonical encoding comparison (quotient representation); a valid
 * encoding (including the all-zero identity) is not an acceptable
 * authentication public key -- ristretto255_verify rejects identity A.
 */

static PyObject *
py_scalar_reduce_wide(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:scalar_reduce_wide", &in)) {
        return NULL;
    }
    if (expect_len(&in, 64, "in") < 0) {
        PyBuffer_Release(&in);
        return NULL;
    }
    result = PyBytes_FromStringAndSize(NULL, SCALAR_LEN);
    if (result != NULL) {
        scalar_reduce_wide((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)in.buf);
    }
    PyBuffer_Release(&in);
    return result;
}

static PyObject *
py_scalar_reduce_hash(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:scalar_reduce_hash", &in)) {
        return NULL;
    }
    if (expect_len(&in, SCALAR_LEN, "in") < 0) {
        PyBuffer_Release(&in);
        return NULL;
    }
    result = PyBytes_FromStringAndSize(NULL, SCALAR_LEN);
    if (result != NULL) {
        scalar_reduce_hash((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)in.buf);
    }
    PyBuffer_Release(&in);
    return result;
}

static PyObject *
py_sc_mul32(PyObject *self, PyObject *args)
{
    Py_buffer a, b;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*:sc_mul32", &a, &b)) {
        return NULL;
    }
    if (expect_len(&a, SCALAR_LEN, "a") < 0 ||
        expect_len(&b, SCALAR_LEN, "b") < 0) {
        PyBuffer_Release(&b);
        PyBuffer_Release(&a);
        return NULL;
    }
    result = PyBytes_FromStringAndSize(NULL, SCALAR_LEN);
    if (result != NULL) {
        sc_mul32((uint8_t *)PyBytes_AS_STRING(result),
                 (const uint8_t *)a.buf, (const uint8_t *)b.buf);
    }
    PyBuffer_Release(&b);
    PyBuffer_Release(&a);
    return result;
}

static PyObject *
py_sc_add32(PyObject *self, PyObject *args)
{
    Py_buffer a, b;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*:sc_add32", &a, &b)) {
        return NULL;
    }
    if (expect_len(&a, SCALAR_LEN, "a") < 0 ||
        expect_len(&b, SCALAR_LEN, "b") < 0) {
        PyBuffer_Release(&b);
        PyBuffer_Release(&a);
        return NULL;
    }
    result = PyBytes_FromStringAndSize(NULL, SCALAR_LEN);
    if (result != NULL) {
        sc_add32((uint8_t *)PyBytes_AS_STRING(result),
                 (const uint8_t *)a.buf, (const uint8_t *)b.buf);
    }
    PyBuffer_Release(&b);
    PyBuffer_Release(&a);
    return result;
}

static PyObject *
py_sc_is_canonical(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:sc_is_canonical", &in)) {
        return NULL;
    }
    if (expect_len(&in, SCALAR_LEN, "in") < 0) {
        PyBuffer_Release(&in);
        return NULL;
    }
    result = PyBool_FromLong(sc_is_canonical((const uint8_t *)in.buf));
    PyBuffer_Release(&in);
    return result;
}

static PyObject *
py_ristretto255_base(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:ristretto255_base", &in)) {
        return NULL;
    }
    if (expect_len(&in, SCALAR_LEN, "scalar") < 0) {
        PyBuffer_Release(&in);
        return NULL;
    }
    result = PyBytes_FromStringAndSize(NULL, 32);
    if (result != NULL) {
        ristretto255_base((uint8_t *)PyBytes_AS_STRING(result), (const uint8_t *)in.buf);
    }
    PyBuffer_Release(&in);
    return result;
}

static PyObject *
py_ristretto255_is_canonical(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*:ristretto255_is_canonical", &in)) {
        return NULL;
    }
    if (expect_len(&in, 32, "in") < 0) {
        PyBuffer_Release(&in);
        return NULL;
    }
    result = PyBool_FromLong(ristretto255_is_canonical((const uint8_t *)in.buf));
    PyBuffer_Release(&in);
    return result;
}

static PyObject *
py_ristretto255_verify(PyObject *self, PyObject *args)
{
    Py_buffer a, r, s, c;
    PyObject *result;

    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*y*y*:ristretto255_verify", &a, &r, &s, &c)) {
        return NULL;
    }
    if (expect_len(&a, 32, "A") < 0 ||
        expect_len(&r, 32, "R") < 0 ||
        expect_len(&s, 32, "s") < 0 ||
        expect_len(&c, 32, "c") < 0) {
        PyBuffer_Release(&c);
        PyBuffer_Release(&s);
        PyBuffer_Release(&r);
        PyBuffer_Release(&a);
        return NULL;
    }
    result = PyBool_FromLong(
        ristretto255_verify((const uint8_t *)a.buf, (const uint8_t *)r.buf,
                            (const uint8_t *)s.buf, (const uint8_t *)c.buf));
    PyBuffer_Release(&c);
    PyBuffer_Release(&s);
    PyBuffer_Release(&r);
    PyBuffer_Release(&a);
    return result;
}

static PyMethodDef module_methods[] = {
    {"ed25519_genpub", py_ed25519_genpub, METH_VARARGS, PyDoc_STR("Return an Ed25519 public key for a 32-byte secret key.")},
    {"ed25519_sign", py_ed25519_sign, METH_VARARGS, PyDoc_STR("Return a 64-byte Ed25519 signature for sec, pub, and data.")},
    {"ed25519_verify", py_ed25519_verify, METH_VARARGS, PyDoc_STR("Return True if sig verifies for pub and data.")},
    {"x25519_base", py_x25519_base, METH_VARARGS, PyDoc_STR("Return the X25519 public value for a 32-byte scalar.")},
    {"x25519", py_x25519, METH_VARARGS, PyDoc_STR("Return the X25519 shared value for scalar and point.")},
    {"pk_ed25519_to_x25519", py_pk_ed25519_to_x25519, METH_VARARGS, PyDoc_STR("Convert an Ed25519 public key to an X25519 public key.")},
    {"sk_ed25519_to_x25519", py_sk_ed25519_to_x25519, METH_VARARGS, PyDoc_STR("Convert an Ed25519 secret key to an X25519 secret key.")},
    {"scalar_reduce_wide", py_scalar_reduce_wide, METH_VARARGS, PyDoc_STR("Reduce a 64-byte little-endian integer modulo L, returning 32 bytes.")},
    {"scalar_reduce_hash", py_scalar_reduce_hash, METH_VARARGS, PyDoc_STR("Reduce a 32-byte little-endian hash modulo L, returning 32 bytes.")},
    {"sc_mul32", py_sc_mul32, METH_VARARGS, PyDoc_STR("Return a * b mod L for two 32-byte little-endian scalars.")},
    {"sc_add32", py_sc_add32, METH_VARARGS, PyDoc_STR("Return a + b mod L for two 32-byte little-endian scalars.")},
    {"sc_is_canonical", py_sc_is_canonical, METH_VARARGS, PyDoc_STR("Return True if a 32-byte little-endian scalar is canonical (value < L).")},
    {"ristretto255_base", py_ristretto255_base, METH_VARARGS, PyDoc_STR("Return the canonical Ristretto255 encoding of scalar * G.")},
    {"ristretto255_is_canonical", py_ristretto255_is_canonical, METH_VARARGS, PyDoc_STR("Return True if a 32-byte Ristretto255 encoding is a valid (canonical) encoding.")},
    {"ristretto255_verify", py_ristretto255_verify, METH_VARARGS, PyDoc_STR("Return True if s * G - c * A == R; canonical encodings only, identity A rejected.")},
    {"eddsa_genpub", py_ed25519_genpub, METH_VARARGS, PyDoc_STR("Obsolete alias for ed25519_genpub.")},
    {"eddsa_sign", py_ed25519_sign, METH_VARARGS, PyDoc_STR("Obsolete alias for ed25519_sign.")},
    {"eddsa_verify", py_ed25519_verify, METH_VARARGS, PyDoc_STR("Obsolete alias for ed25519_verify.")},
    {"DH", py_x25519, METH_VARARGS, PyDoc_STR("Obsolete alias for x25519.")},
    {"eddsa_pk_eddsa_to_dh", py_pk_ed25519_to_x25519, METH_VARARGS, PyDoc_STR("Obsolete alias for pk_ed25519_to_x25519.")},
    {"eddsa_sk_eddsa_to_dh", py_sk_ed25519_to_x25519, METH_VARARGS, PyDoc_STR("Obsolete alias for sk_ed25519_to_x25519.")},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT,
    "_eddsa",
    PyDoc_STR("CPython bindings for libeddsa."),
    -1,
    module_methods,
    NULL,
    NULL,
    NULL,
    NULL
};

PYEDDSA_MODINIT_FUNC
PyInit__eddsa(void)
{
    PyObject *module = PyModule_Create(&moduledef);
    if (module == NULL) {
        return NULL;
    }
    if (PyModule_AddIntConstant(module, "ED25519_KEY_LEN", ED25519_KEY_LEN) < 0 ||
        PyModule_AddIntConstant(module, "ED25519_SIG_LEN", ED25519_SIG_LEN) < 0 ||
        PyModule_AddIntConstant(module, "X25519_KEY_LEN", X25519_KEY_LEN) < 0 ||
        PyModule_AddIntConstant(module, "SCALAR_LEN", SCALAR_LEN) < 0) {
        Py_DECREF(module);
        return NULL;
    }
    return module;
}
