# GP-Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)

GP-Scanner adalah tool pemindai kerentanan web berbasis template YAML ringan yang dirancang dengan filosofi kecepatan dan kemudahan kustomisasi (mirip arsitektur Nuclei). Tool ini memungkinkan Anda mendeteksi file sensitif yang terbuka, direktori terekspos, atau kesalahan konfigurasi (*misconfiguration*) secara modular.

![GP-Scanner Terminal Preview](assets/scanner-preview.svg)

---

## Fitur Utama

- **Menu Interaktif**: Cukup jalankan `python3 gp_scanner.py` tanpa argumen untuk masuk ke menu interaktif dengan branding **By Gopyr**.
- **Template YAML Modular**: Aturan deteksi dipisahkan dalam file YAML di folder `templates/`, sehingga sangat mudah ditambah atau dimodifikasi tanpa mengubah kode inti.
- **Matcher Fleksibel**: Mendukung pencocokan berdasarkan status code HTTP (`status`) dan kata kunci teks (`word`).
- **Laporan Terstruktur JSON**: Menyimpan hasil temuan kerentanan secara lengkap ke file laporan JSON.

---

## Cara Penggunaan

### Mode Interaktif
```bash
python3 gp_scanner.py
```

### Mode Command Line
```bash
python3 gp_scanner.py "http://localhost:3000" --templates ./templates --output scan_report.json
```

---

## Cara Menambah Template Baru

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

---

## Lisensi

[MIT License](LICENSE) - Bebas digunakan dan dikembangkan oleh komunitas.
