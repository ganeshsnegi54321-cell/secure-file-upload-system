# 🔐 Secure File Upload System — Text Encryption & Decryption

A browser-based tool to **encrypt and decrypt text** using classical ciphers, modern symmetric algorithms, and asymmetric cryptography. Everything runs **100% client-side** (HTML, CSS, JavaScript), so no data is ever sent to a server.

**Team ID:** WAS-V-2026-T001

**Team Members:**
- Ayush Purohit
- Ganesh Singh Negi
- Kalpit Singh Negi

---

## ✨ Features

- Sidebar navigation to switch between 10 algorithms
- Encrypt / Decrypt mode toggle
- Type or paste text, or **upload a `.txt` file** as input
- **Copy output** to clipboard or **download it as a `.txt` file**
- Input validation with clear error messages (wrong key, invalid ciphertext, etc.)
- Responsive layout built with Tailwind CSS

## 🧮 Supported Algorithms

| Category | Algorithm | Notes |
|---|---|---|
| **A. Classical ciphers** | Caesar | Configurable shift |
| | Affine | Keys `a` and `b` (`a` must be coprime with 26) |
| | Vigenere | Repeating keyword |
| | Playfair | 5×5 key square, letters processed in pairs |
| | Hill | 2×2 or 3×3 key matrix (mod 26) |
| **B. Modern symmetric** | AES | Passphrase mode via CryptoJS |
| | DES | Passphrase mode via CryptoJS |
| | 3DES | Passphrase mode via CryptoJS |
| **C. Asymmetric** | RSA | 1024 / 2048-bit key generation, PKCS#1 v1.5 padding (JSEncrypt) |
| | Diffie-Hellman | Key exchange demo using BigInt |

## 🛠️ Tech Stack

- **HTML5 / CSS3 / JavaScript (ES6+)**
- [Tailwind CSS](https://tailwindcss.com/) (via CDN)
- [CryptoJS 4.2.0](https://cryptojs.gitbook.io/docs/) — AES, DES, 3DES
- [JSEncrypt 3.3.2](https://github.com/travist/jsencrypt) — RSA

## 📁 Project Structure

```
.
├── index.html        # Page layout and library imports
├── script.js         # Cipher logic, algorithm registry, UI engine
├── styles.css        # Custom styles (buttons, panels, watermark)
└── images/
    ├── college-logo.png
    ├── ayush.jpg
    ├── ganesh.jpg
    └── kalpit.jpg
```

## 🚀 Getting Started

No installation or build step is needed.

1. Clone or download this repository:
   ```bash
   git clone https://github.com/<your-username>/<your-repo-name>.git
   cd <your-repo-name>
   ```
2. Open `index.html` in any modern browser.

> **Note:** An internet connection is required on first load because Tailwind CSS, CryptoJS, and JSEncrypt are loaded from CDNs.

## 📖 How to Use

1. Select an algorithm from the left sidebar.
2. Choose **Encrypt** or **Decrypt**.
3. Enter your text, or click **Upload .txt** to load it from a file.
4. Fill in the configuration (key, shift, keyword, etc.).
5. Click the action button to run.
6. Copy the result or download it as a `.txt` file.

### Example inputs

| Algorithm | Config | Input | Output |
|---|---|---|---|
| Caesar | Shift = 3 | `HELLO` | `KHOOR` |
| Vigenere | Keyword = `LEMON` | `ATTACKATDAWN` | `LXFOPVEFRNHR` |

### RSA workflow

1. Select the key size and click **Generate key pair**.
2. In **Encrypt** mode, the public key is used. Text must be short (about 117 bytes for 1024-bit keys).
3. In **Decrypt** mode, paste the ciphertext and use the matching private key.

### Diffie-Hellman workflow

1. Click **Generate random private keys**.
2. Click **Compute** to see both public keys and confirm that User A and User B derive the same shared secret.

## ⚠️ Disclaimer

This project is built for **educational purposes**. Please do not use it to protect sensitive real-world data.

- Classical ciphers (Caesar, Affine, Vigenere, Playfair, Hill) are easily broken.
- DES and 3DES are considered outdated.
- CryptoJS passphrase mode derives keys with an MD5-based method, which is weak by modern standards.
- Diffie-Hellman uses toy parameters (`p = 2^127 − 1`, `g = 3`). Real systems use 2048-bit or larger primes.
- RSA uses PKCS#1 v1.5 padding rather than OAEP.

## 🔮 Future Improvements

- Encrypt and decrypt actual files (PDF, images, etc.), not just text
- Add Base64 / hashing utilities (SHA-256, etc.)
- Use PBKDF2 / AES-GCM through the Web Crypto API
- Dark mode

## 📄 License

This project is released under the [MIT License](LICENSE). *(Add a `LICENSE` file to your repository.)*

---

Made with ❤️ by Team **WAS-V-2026-T001**
