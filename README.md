# GP-Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)

GP-Scanner memindai kerentanan web memakai template YAML. Cara kerjanya mirip Nuclei: aturan deteksi ditulis di file YAML, bukan di kode, jadi menambah atau mengubah pengecekan tidak perlu menyentuh kode inti. Cocok untuk mencari file sensitif yang terbuka, direktori terekspos, atau kesalahan konfigurasi (*misconfiguration*).

![GP-Scanner Terminal Preview](assets/scanner-preview.svg)

## Fitur

- Jalankan `python3 gp_scanner.py` tanpa argumen untuk masuk ke menu interaktif By Gopyr.
- Aturan deteksi terpisah di folder `templates/` dalam file YAML.
- Matcher mendukung status code HTTP (`status`) dan kata kunci teks (`word`).
- Hasil pemindaian disimpan ke file JSON.

## Cara Penggunaan

Mode interaktif:
```bash
python3 gp_scanner.py
```

Mode command line:
```bash
python3 gp_scanner.py "http://localhost:3000" --templates ./templates --output scan_report.json
```

## Menambah Template Baru

Buat file YAML baru di dalam folder `templates/` dengan format berikut:
```yaml
id: custom-check
info:
  name: Custom Vulnerability Check
  severity: medium
requests:
  - method: GET
    path: /path/to/check
    matchers:
      - type: status
        value: 200
      - type: word
        value: ["SecretKeyword"]
```

## Lisensi

[MIT License](LICENSE)
- 2026-11-11 test: cover edge case for empty list
- 2026-11-14 fix: guard against undefined config value
