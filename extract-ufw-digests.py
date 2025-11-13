#!/usr/bin/env python3

import argparse
import json

from uefi_firmware_digests import *

def main():
    parser = argparse.ArgumentParser(description='Extract digests of uefi firmware')
    parser.add_argument("ufw_type",help="type of the uefi firmware image e.g. smc, inspur, lenovo")
    parser.add_argument("ufw_pathname",help="pathname of the uefi firmware image")
    args = parser.parse_args()
    
    fw_digests=extract_firmware_scrtm_digests(args.ufw_type, args.ufw_pathname)
    if fw_digests:
        print(json.dumps(fw_digests))
    else:
        sys.exit(1)
        
if __name__ == "__main__":
    main()
