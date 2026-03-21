#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import multiprocessing
import os
import pathlib
import string
import sys

import click
import yara

STRIP_CHARS = string.punctuation.replace('+', '')

def report(report_queue, result_directory):
    '''Get YARA matches and write results to a file'''
    pass

def match_yara(scan_queue, report_queue):
    pass

@click.command(short_help='Scan files like ScanCode Toolkit but with YARA rules')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--rules', '-r', 'rules_file', required=True, help='compiled YARA rules file',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--verbose', '-v', is_flag=True)
def main(input_directory, out_directory, rules_file, jobs, verbose):
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # try to load the rules with YARA
    try:
        rules = yara.load(str(rules_file))
    except yara.Error as e:
        print(e, file=sys.stderr)
        sys.exit(1)

    for r in rules:
        rule_type = r.meta['type']
        break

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

    # create several queues, depending on the number of processes
    scan_manager = multiprocessing.Manager()

    scan_queue = scan_manager.Queue(maxsize=0)
    report_queue = scan_manager.Queue(maxsize=0)
    process_pool = []

    # add the process for the reporting queue
    p = multiprocessing.Process(target=report, args=(report_queue, out_directory))
    process_pool.append(p)

    for i in range(0, jobs):
        p = multiprocessing.Process(target=match_yara, args=(scan_queue, report_queue))
        process_pool.append(p)

    # now walk the input directory, and scan each file. This will later be
    # turned into a proper multiprocessed version with a queue
    for directory, _, files in input_directory.walk():
        for f in sorted(files):
            if verbose:
                print(f"Processing {directory / f}")

            # first clean the content, similar as for the rules
            with open(directory / f, 'rb') as infile:
                try:
                    file_content = infile.read()
                    # compute the hash of the file, so data
                    # can be cached for later use
                    file_hash = hashlib.sha256(file_content).hexdigest()
                    if rule_type == 'normal':
                        tokens = file_content.decode().split()
                        content = " ".join(tokens)
                    elif rule_type == 'cleaned':
                        tokens = file_content.lower().decode().split()
                        content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), tokens)))
                except Exception as e:
                    print(f"Could not process {directory / f}: {e}", file=sys.stderr)
                    continue

                matches = rules.match(data=content, timeout=60)
                if matches:
                    if verbose:
                        print(f"Match found for {directory / f}")
                for m in matches:
                    print(m.meta)

if __name__ == "__main__":
    main()
