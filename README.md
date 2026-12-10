# Cryptobox

Cryptobox is a collection of cryptography utilities that run locally in the browser. It supports key generation, converting between key kinds, formats, and encodings, signature generation and verification, and key exchange. RSA, ECDSA/ECDH with all NIST and SECG curves, Ed25519, Ed448, X25519, X448, ML-DSA, and ML-KEM are all supported.

The bulk of the cryptography is offloaded to a Rust/WebAssembly library to make it fast.

You can try it out yourself at [lucasbaizer.github.io/cryptobox](https://lucasbaizer.github.io/cryptobox).

## Acknowledgements

The vast majority of the code here was written by Grok. I just wanted this simple utility that I would use a couple times a month, and knew it would be nice to have, but didn't feel it was worth the time to craft it myself. I dictated the general project structure, the UI, how the crypto math should be implemented, etc., but wrote almost zero actual code. As such, the code is kind of gross, and the UI kind of has that vibe-coded feel to it, but it gets the job done!

## License

Cryptobox is licensed under the MIT license:

```
Copyright (c) 2026 Lucas Baizer

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```
