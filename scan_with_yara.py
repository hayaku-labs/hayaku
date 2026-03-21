#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import multiprocessing
import os
import pathlib
import sys

import click
import yara

@click.command(short_help='Scan files like ScanCode Toolkit but with YARA rules')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--rules', '-r', 'rules_file', required=True, help='compiled YARA rules file',
              type=click.Path(exists=True, path_type=pathlib.Path))
def main(input_directory, rules_file):
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # try to load the rules with YARA
    try:
        rules = yara.load(str(rules_file))
    except yara.Error as e:
        print(e, file=sys.stderr)
        sys.exit(1)

    # load the JSON metadata, from the same directory
    # as the YARA compiled rules
    json_directory = rules_file.parent
    if not (json_directory / 'licenses_meta.json').exists():
        print("Licenses meta data JSON not found", file=sys.stderr)
        sys.exit(1)
    if not (json_directory / 'rules_meta.json').exists():
        print("Rules meta data JSON not found", file=sys.stderr)
        sys.exit(1)

    with open(json_directory / 'licenses_meta.json') as json_file:
        licenses_meta = json.load(json_file)
    with open(json_directory / 'rules_meta.json') as json_file:
        rules_meta = json.load(json_file)

    matches = rules.match(str(input_directory / 'LICENSE'))
    for m in matches:
        print(m.meta)

if __name__ == "__main__":
    main()
