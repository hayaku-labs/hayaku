#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import hashlib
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
              type=click.Path(exists=True))
def main(input_directory, rules_file):
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # try to load the rules with YARA
    try:
        rules = yara.load(rules_file)
    except yara.Error as e:
        print(e, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
