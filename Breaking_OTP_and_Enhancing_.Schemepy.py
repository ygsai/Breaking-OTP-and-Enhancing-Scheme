import secrets

#partI breaking the cipher
hex_messages = [
    "b51667c4ca3d0d4bbb98d00891cc7ff0ae1c8da807",
    "b54526c09e7c4859a98c800a9b9b2bb5f6488da807",
    "a5537585ca3a4456bed5c144879c6af6b3488da807",
    "bd446389992c4c5bbf8680129d9f62f7ba0d8da807",
    "b25926de852e4918ad9cd40c9b997fb5a518cceb42",
    "bf5768898b325457b490801086952be1be01dea807",
    "af4667ca8f2f0d55bb9ec5449d982bf0b71bd4a807"
]
#convert hex strings to byte arrays
cipher_messages = []
for hex_str in hex_messages:
    cipher_bytes = bytes.fromhex(hex_str)
    cipher_messages.append(cipher_bytes)
#find the maximum length among ciphertexts
max_cipher_length = 0
for message in cipher_messages:
    if len(message) > max_cipher_length:
        max_cipher_length = len(message)
#prepare a placeholder for the key where none is unknown
recovered_key = [None] * max_cipher_length
#Check if byte corresponds to lowercase letter or space
def is_lowercase_or_space(byte_value):
    if byte_value == 0x20:
        return True
    if 97 <= byte_value <= 122:
        return True
    return False
#guess the key positions using space assumption
for idx_a, cipher_a in enumerate(cipher_messages):
    for idx_b, cipher_b in enumerate(cipher_messages):
        if idx_a == idx_b:
            continue
        compare_length = min(len(cipher_a), len(cipher_b))
        for pos in range(compare_length):
            if recovered_key[pos] is None:
                xor_res = cipher_a[pos] ^ cipher_b[pos]
                is_letter = (65 <= xor_res <= 90) or (97 <= xor_res <= 122)
                if is_letter:
                    valid_guess = True
                    for message in cipher_messages:
                        if pos < len(message):
                            test_char = message[pos] ^ (cipher_a[pos] ^ 0x20)
                            if not is_lowercase_or_space(test_char):
                                valid_guess = False
                                break
                    if valid_guess:
                        recovered_key[pos] = cipher_a[pos] ^ 0x20
print("Part I:Breaking the cipher\n")
for idx, ct in enumerate(cipher_messages, 1):
    print("Encrypted message {}: {}".format(idx, ct.hex()))
#get the recovered key
key_disp = ""
for k in recovered_key:
    if k is not None:
        key_disp += "{:02x}".format(k)
    else:
        key_disp += "¿¿"
print("\nKey:", key_disp)
#decrypt a ciphertext with a partially known key
def decrypt_message(cipher_bytes, key_array):
    decrypted_chars = []
    for index, byte_value in enumerate(cipher_bytes):
        if index < len(key_array) and key_array[index] is not None:
            plain_char = chr(byte_value ^ key_array[index])
            decrypted_chars.append(plain_char)
        else:
            decrypted_chars.append("¿")
    return "".join(decrypted_chars)
for idx, ct in enumerate(cipher_messages, 1):
    decrypted = decrypt_message(ct, recovered_key)
    print("Decrypted message {}: {}".format(idx, decrypted))

#partII creating a better encryption scheme
print("\nPart II:Creating a better encryption scheme\n")
#replace unknown chars with spaces
plaintext = []
for ct in cipher_messages:
    decrypted = decrypt_message(ct, recovered_key)
    decrypted = decrypted.replace("¿", " ")
    plaintext.append(decrypted)
#encrypt with new unique random keys
rand_keys = []
encrypted_messages = []
for pt in plaintext:
    pt_bytes = pt.encode("utf-8")
    random_key = secrets.token_bytes(len(pt_bytes))
    rand_keys.append(random_key)
    encrypted = []
    for b, k in zip(pt_bytes, random_key):
        encrypted.append(b ^ k)
    encrypted_bytes = bytes(encrypted)
    encrypted_messages.append(encrypted_bytes)
for idx, ct in enumerate(encrypted_messages, 1):
    print("New encrypted message {}: {}".format(idx, ct.hex()))

#part III testing the breaking method
print("\nPart III:Testing the breaking method on the new scheme\n")
# Prepare new key guess array
new_max_len = 0
for message in encrypted_messages:
    if len(message) > new_max_len:
        new_max_len = len(message)
guessed_new_key = [None] * new_max_len
#try breaking again with same method
for idx_a, cipher_a in enumerate(encrypted_messages):
    for idx_b, cipher_b in enumerate(encrypted_messages):
        if idx_a == idx_b:
            continue
        compare_length = min(len(cipher_a), len(cipher_b))
        for pos in range(compare_length):
            if guessed_new_key[pos] is None:
                xor_res = cipher_a[pos] ^ cipher_b[pos]
                is_letter = (65 <= xor_res <= 90) or (97 <= xor_res <= 122)
                if is_letter:
                    valid = True
                    for message in encrypted_messages:
                        if pos < len(message):
                            test_char = message[pos] ^ (cipher_a[pos] ^ 0x20)
                            if not is_lowercase_or_space(test_char):
                                valid = False
                                break
                    if valid:
                        guessed_new_key[pos] = cipher_a[pos] ^ 0x20
#show guessed key
new_key_text = ""
for k in guessed_new_key:
    if k is not None:
        new_key_text += "{:02x}".format(k)
    else:
        new_key_text += "¿¿"
print("Key:", new_key_text)
#decryption with guessed key
for idx, ct in enumerate(encrypted_messages, 1):
    decrypted = decrypt_message(ct, guessed_new_key)
    print("Decrypted message {}: {}".format(idx, decrypted))


