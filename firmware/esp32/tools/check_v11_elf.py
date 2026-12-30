"""Post-link safety test. Invoke with the Xtensa nm tool and firmware.elf."""
import subprocess
import sys

symbols = {line.split()[-1] for line in subprocess.check_output(
    [sys.argv[1], sys.argv[2]], text=True).splitlines() if line.split()}
if 'nvs_flash_init' not in symbols or 'nvs_flash_erase' in symbols:
    sys.exit('Cardputer v1.1 must initialize NVS without a flash erase fallback')
print('NVS initialization present, no nvs_flash_erase linked')
