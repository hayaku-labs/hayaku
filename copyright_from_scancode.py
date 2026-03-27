#!/usr/bin/env python

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import json
import pathlib
import sys

import click

@click.command(short_help='Generate a YARA copyright rule from ScanCode Toolkit reports')
@click.option('--infile', '-i', required=True, help='ScanCode Toolkit report',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--outfile', '-o', required=True, help='compiled YARA rules file',
              type=click.Path(path_type=pathlib.Path))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--verbose', '-v', is_flag=True)
def main(infile, outfile, purl, verbose):
    with open(infile, 'r') as i:
        try:
            scancode_result = json.load(i)
        except UnicodeDecodeError as e:
            print(f"Could not load {infile}, exiting", file=sys.stderr)
            sys.exit(1)
        except json.decoder.JSONDecodeError as e:
            print(f"Could not load {infile} as valid JSON, exiting", file=sys.stderr)
            sys.exit(1)

    # sanity checks
    if not 'files' in scancode_result:
        print("'files' not found in result, exiting", file=sys.stderr)
        sys.exit(1)

    copyrights = set()
    output_format_version = ''
    for h in scancode_result['headers']:
        output_format_version = h.get('output_format_version', '')

    if not output_format_version:
        for f in scancode_result['files']:
            copyrights.update(map(lambda x: x['value'], f['copyrights']))
    else:
        for f in scancode_result['files']:
            copyrights.update(map(lambda x: x['copyright'], f['copyrights']))

    rule_name = purl.split(':', maxsplit=1)[-1].replace('-', '__')
    rule_name = rule_name.replace('+', '_plus_')
    rule_name = rule_name.replace('.', '__')
    rule_name = rule_name.replace('/', '_')
    rule_name = rule_name.replace('@', '_')
    rule_name = "rule_" + rule_name

    with open(outfile, 'w') as o:
        o.write(f'rule {rule_name}: copyright\n')
        o.write('{\n')
        o.write('    meta:\n')
        o.write('        description = "Rule for copyright hints"\n')
        o.write(f'        purl = "{purl}"\n')
        o.write('    strings:\n')

        counter = 1
        for s in sorted(copyrights):
            o.write(f'        $string{counter} = "{s}"\n')
            counter += 1
        o.write('    condition:\n')
        o.write('        any of ($string*)\n')
        o.write('}')


if __name__ == "__main__":
    main()
