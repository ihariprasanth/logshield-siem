# logshield-siem

Zero-dependency **SOC / Cybersecurity** log analyzer detecting SQL injection (`T1190`), XSS (`T1190`), path traversal (`T1083`), and authentication brute-force bursts (`T1110`), emitting MITRE ATT&CK-tagged JSON alerts.

## Run & Test

```bash
python -m unittest discover -s tests -v
python src/logshield.py path/to/access.log --threshold 5
```

## License

MIT License — see [LICENSE](LICENSE).
