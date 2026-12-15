# Linux-Thetis-TOTP-Displayer
a simple python script to display TOTP codes from a Thetis security key, written for linux, because i couldn't find any open source linux tool for this.

# Usage
first install and configure some stuff:
```
sudo apt install pcscd libpcsclite-dev swig python3-dev python3-venv build-essential
sudo systemctl enable --now pcscd
python3 -m venv ~/.venvs/thetis
~/.venvs/thetis/bin/pip install pyscard fido2
```

then try if it works (make sure to have your thetis stick plugged in first):
```
~/.venvs/thetis/bin/python thetis_totp.py
```

if it works, it should look something like this:

<img width="525" height="198" alt="2026-12-15_03-26" src="https://github.com/user-attachments/assets/2e7fde31-1f4c-47f5-b6fc-6f8b5e3acf8a" />


if it doesn't work, ask your favorite LLM to fix it.
