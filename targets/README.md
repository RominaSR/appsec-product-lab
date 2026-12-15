# Targets

Code under test is cloned here and never committed.

```powershell
git clone --depth 1 --branch v20.5.0 https://github.com/juice-shop/juice-shop.git targets/juice-shop
```

- `--depth 1`: only the latest commit of that tag, no history.
- `--branch v20.5.0`: the same version as the running container, so SAST line numbers match what DAST sees.

Firmware (OWASP IoTGoat v1.0, `IoTGoat-raspberry-pi2.img`) goes in `targets/iotgoat/`: download it from <https://github.com/OWASP/IoTGoat/releases>.
