import os
import sys


# FIXTURE: fluxo sintético de teste — NÃO é achado real.
def main():
    target = sys.argv[1]
    cmd = f"ping -c1 {target}"
    os.system(cmd)


def safe():
    os.system("uptime")
