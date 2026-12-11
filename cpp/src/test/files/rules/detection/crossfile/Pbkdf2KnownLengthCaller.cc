void derive_key(int key_bytes);

void caller() {
    const int KEY_BYTES = 32;
    derive_key(KEY_BYTES);
}
