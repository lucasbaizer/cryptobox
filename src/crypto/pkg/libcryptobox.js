/* @ts-self-types="./libcryptobox.d.ts" */
import * as wasm from "./libcryptobox_bg.wasm";
import { __wbg_set_wasm } from "./libcryptobox_bg.js";

__wbg_set_wasm(wasm);
wasm.__wbindgen_start();
export {
    AffinePoint, EcdsaSignature, binary_decode, binary_ecdh, binary_ecdsa_sign, binary_ecdsa_verify, binary_encode, binary_multiply_g, binary_on_curve, ed25519_public_key, ed448_public_key, prime_decode, prime_decompress, prime_ecdh, prime_ecdsa_sign, prime_ecdsa_verify, prime_encode, prime_multiply_g, prime_on_curve, x25519, x25519_public_key, x448, x448_public_key
} from "./libcryptobox_bg.js";
