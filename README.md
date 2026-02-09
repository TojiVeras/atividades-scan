# Scanners de Vulnerabilidades Web

## Arquivos

- `sqli_scan.py` - Scanner para SQL Injection
- `xss_scan.py` - Scanner para XSS

## Instalação

```bash
pip install -r requirements.txt
```

## Uso

### Scanner

```bash
# SQL Injection
python sqli_scan.py http://testphp.vulnweb.com

# XSS
python xss_scan.py http://testphp.vulnweb.com
```