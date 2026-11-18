#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import json
import os
import pathlib
import re
import string
import sys

import click
import frontmatter
import yara_x

# YARA escape sequences
ESCAPE = str.maketrans({'"': '\\"',
                        '\\': '\\\\',
                        '\t': '\\t',
                        '\n': '\\n'})

# YARA/YARA-X regular expression escape sequences
# https://yara.readthedocs.io/en/latest/writingrules.html#regular-expressions
# https://virustotal.github.io/yara-x/docs/writing_rules/regular-expressions/
RE_ESCAPE = str.maketrans({'?': r'\?', '^': r'\^', '$': r'\$', '.': r'\.',
                           '|': r'\|', '(': r'\(', ')': r'\)', '[': r'\[', ']': r'\]',
                           '+': r'\+', '*': r'\*', '\\': '\\\\', '/': r'\/',
                           '{': r'\{', '}': r'\}'})

STRIP_CHARS = string.punctuation.replace('+', '')

# regular expression for valid years in (for example) copyrights
# TODO: update in 2030
RE_YEARS = re.compile(r'(19\d{2}|20[0-2]\d{1})')


def prepare_yara_line(keyword, counter, s):
    '''Prepare a YARA line. Depending on whether or not certain patterns are
       found these are either regular lines (with some escaping for YARA) or
       regular expressions with regular expression escaping'''

    # keep track of how many characters are potentially "missing"
    # This is for replacing https:// with http?://
    #
    # In the rules there is a check for file size and a scanned
    # file needs to be at least this file size. If characters are
    # removed (which is potentially the case with https:// if it
    # matches http:// ) the file size might need to be recalculated.
    s_count = 0
    is_regex = False

    # first see if this is a regex string or not
    if 'http://' in s or 'https://' in s:
        is_regex = True

    #if re.findall(RE_YEARS, s) != []:
    #    is_regex = True

    # Create a yara line. This is different for
    # regex lines and "normal" lines.
    if is_regex:
        # First escape all characters that need to be escaped
        # before introducing regex characters that should not
        # be replaced.
        s_translated = s.translate(RE_ESCAPE)

        # replace all occurences of http:// with https?://
        # so it matches both http:// and https://
        s_translated = s_translated.replace(r'http:\/\/', r'https?:\/\/')

        # replace all https:// with https?://
        s_count = s_translated.count(r'https:\/\/')
        s_translated = s_translated.replace(r'https:\/\/', r'https?:\/\/')

        # TODO: in many of the .LICENSE files the years are fixed
        #if re.findall(RE_YEARS, s_translated) != []:
        #    for r in re.findall(RE_YEARS, s_translated):
        #        s_translated = s_translated.replace(r, r'19\d{2}|20\d{2}')

        if keyword == 'required':
            yara_line = f"        ${keyword}{counter} = /{s_translated}/ fullword private\n"
        else:
            yara_line = f"        ${keyword}{counter} = /{s_translated}/ fullword\n"
    else:
        s_translated = s.translate(ESCAPE)
        if keyword == 'required':
            yara_line = f"        ${keyword}{counter} = \"{s_translated}\" fullword private\n"
        else:
            yara_line = f"        ${keyword}{counter} = \"{s_translated}\" fullword\n"
    return (yara_line, s_count)

def write_file(out_name, required_phrases, content, meta, rule_name,
               sequence_length, tags, file_size, token_overlap, words):
    with open(out_name, mode='w', encoding='utf-8') as yara_file:
        # first the rule name, with tags
        yara_tags = " ".join(tags)
        yara_file.write(f'rule {rule_name}: {yara_tags}\n')

        # then create the metadata section
        yara_file.write("{")
        counter = 1

        yara_file.write('\n    meta:\n')
        for (k, v) in meta.items():
            yara_file.write(f'        {k} = "{v}"\n')
        yara_file.write(f'        overlap = {token_overlap}\n')
        yara_file.write(f'        sequence = {sequence_length}\n')
        yara_file.write(f'        size = {file_size}\n')
        yara_file.write(f'        words = {words}\n')

        # then the strings from the content
        yara_file.write('\n    strings:\n\n')

        counter = 1
        file_size_adjust = 0

        for s in sorted(required_phrases):
            try:
                yara_line, size_adjust = prepare_yara_line('required', counter, s)
                yara_file.write(yara_line)
                counter += 1

                file_size_adjust += size_adjust
            except Exception as e:
                print(e, file=sys.stderr)

        counter = 1

        for s in content:
            try:
                yara_line, size_adjust = prepare_yara_line('string', counter, s)
                yara_file.write(yara_line)
                counter += 1

                file_size_adjust += size_adjust
            except Exception as e:
                print(e, file=sys.stderr)

        # finally the conditions
        yara_file.write('\n    condition:\n')

        # Use the length of rule_content to set a minimum file size (including
        # the adjustments for partial matches).
        # This effectively means that there can be no partial matches apart
        # from https?://
        yara_file.write(f"        filesize >= {file_size - file_size_adjust} and\n")

        if required_phrases:
            yara_file.write("        all of ($required*) and all of ($string*)\n")
        else:
            yara_file.write("        all of ($string*)\n")
        yara_file.write("}")

@click.command(short_help='process ScanCode license rules and output YARA rules')
@click.option('--input-directory', '-i', required=True,
              help='ScanCode Toolkit license data directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--output-directory', '-o', required=True, help='output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--git-revision', '-g', required=True, help='ScanCode Toolkit Git revision')
@click.option('--sequence-length', '-s', 'sequence_lengths', type=click.IntRange(min=1, max=40),
              multiple=True, help='Token sequence length (default: 1)')
@click.option('--token-overlap', '-t', type=click.IntRange(min=0),
              default=1, help='Token sequence overlap (default: 1)')
@click.option('--origin', default='ScanCode Toolkit', show_default=True, help='rule set origin')
def main(input_directory, output_directory, git_revision, sequence_lengths,
         token_overlap, origin):
    # input_directory and output_directory should be real directories
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not output_directory.is_dir():
        print(f"{output_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # check the name of the rule set origin for invalid characters
    invalid = list(set(x for x in origin if not (x in string.ascii_letters or x in string.digits or x in ' -_')))
    if invalid:
        print(f"Invalid character(s) {invalid} in {origin}, exiting.", file=sys.stderr)
        sys.exit(1)

    # use abbreviated Git hash
    git_revision = git_revision[:10]

    # check if a directory 'rules' exists and is a directory
    rule_directory = input_directory / 'rules'
    if not rule_directory.is_dir():
        print(f"{rule_directory} is not a directory or does not exist, exiting.",
              file=sys.stderr)
        sys.exit(1)

    # check if a directory 'licenses' exists and is a directory
    license_directory = input_directory / 'licenses'
    if not license_directory.is_dir():
        print(f"{license_directory} is not a directory or does not exist, exiting.",
              file=sys.stderr)
        sys.exit(1)

    # check sequence lengths
    if not sequence_lengths:
        sequence_lengths = (1,)

    for s in sequence_lengths:
        if token_overlap >= s:
            print(f"Token overlap {token_overlap} equal to or larger than token sequence length {s}, exiting.",
                  file=sys.stderr)
            sys.exit(1)

    # create output directories
    rules_output_base_directory = output_directory / 'rules'
    rules_output_base_directory.mkdir(exist_ok=True)

    licenses_output_base_directory = output_directory / 'licenses'
    licenses_output_base_directory.mkdir(exist_ok=True)

    top_level_name = 'license_rules'

    # cleanup to avoid possible errors, as later these files are
    # opened as "append", so it is easy to get duplicates when doing
    # multiple runs in sequence.
    for sequence_length in sequence_lengths:
        # remove the top top level file
        top_level_file = output_directory / f'{top_level_name}_{sequence_length}.yara'
        top_level_file.unlink(missing_ok=True)

        # remove the top level files
        top_level_file = rules_output_base_directory / f'rules_{sequence_length}.yara'
        top_level_file.unlink(missing_ok=True)
        top_level_file = rules_output_base_directory / f'clues_{sequence_length}.yara'
        top_level_file.unlink(missing_ok=True)
        top_level_file = licenses_output_base_directory / f'licenses_{sequence_length}.yara'
        top_level_file.unlink(missing_ok=True)

    # store the metadata of the licenses, dump to JSON later
    licenses_meta = {'origin': origin, 'git': git_revision, 'count': 0, 'licenses': {}}
    rules_meta = {'origin': origin, 'git': git_revision, 'count': 0, 'rules': {}}
    clues_meta = {'origin': origin, 'git': git_revision, 'count': 0, 'clues': {}}

    licenses_and_rules = [
        {'extension': '.RULE', 'directory': rule_directory},
        {'extension': '.LICENSE', 'directory': license_directory}
    ]

    # walk the rules directory to look for RULE files and the licenses
    # directory for LICENSE files and do the following:
    #
    # 1. cleanup
    # 2. split the content according to the token sequence(s)
    # 3. generate rules
    for license_and_rule in licenses_and_rules:
        extension = license_and_rule['extension']
        tag = origin.replace(' ', '_')
        tag = tag.replace('-', '_')
        tags = [tag.lower()]
        if extension == '.RULE':
            tags.append('from_rule')
        elif extension == '.LICENSE':
            tags.append('from_license')

        # create the directories for each extension/sequence length combination
        for sequence_length in sequence_lengths:
            if extension == '.RULE':
                rules_output_directory = rules_output_base_directory / str(sequence_length)
            elif extension == '.LICENSE':
                rules_output_directory = licenses_output_base_directory / str(sequence_length)

            rules_output_directory.mkdir(parents=True, exist_ok=True)

        for directory, _, files in license_and_rule['directory'].walk():
            for f in sorted(files):
                if (directory / f).suffix != extension:
                    continue

                # parse the YAML frontmatter and extract the content
                with open(directory / f, 'r') as rule_file:
                    rule = frontmatter.load(rule_file)

                if 'is_deprecated' in rule:
                    if rule['is_deprecated']:
                        continue

                is_clue = False

                # TODO: skip license clues for now. These should
                # probably be added back at a later time.
                if 'is_license_clue' in rule:
                    if rule['is_license_clue']:
                        is_clue = True
                        continue

                # TODO: skip false positives for now, leave these for ScanCode
                if 'is_false_positive' in rule:
                    if rule['is_false_positive']:
                        continue

                if extension == '.RULE':
                    if not is_clue:
                        rules_meta['rules'][pathlib.Path(f).stem] = rule.metadata
                    else:
                        clues_meta['clues'][pathlib.Path(f).stem] = rule.metadata
                elif extension == '.LICENSE':
                    licenses_meta['licenses'][pathlib.Path(f).stem] = rule.metadata

                # First clean up the rule name: no strange characters
                # and don't start the rule name with an integer, so always
                # start it with the word 'rule_' to avoid potential clashes
                # with license texts.
                rule_name = pathlib.Path(f).stem.replace('-', '__')
                rule_name = rule_name.replace('+', '_plus_')
                rule_name = rule_name.replace('.', '__')
                if extension == '.RULE':
                    rule_name = "rule_" + rule_name
                elif extension == '.LICENSE':
                    rule_name = "license_" + rule_name

                # rule names in YARA cannot be longer than 128 characters.
                # As there currently only seems to be two or three cases where
                # the name exceeds this length and they are significantly different
                # in the first 128 characters, so the name can be truncated without
                # consequences. In case there will be overlaps yara will complain
                # about it. Until then this is good enough.
                if len(rule_name) > 128:
                    rule_name = rule_name[:128]

                # check if there are "required phrases" in the content
                required_phrases_not_cleaned = set()
                if '{{' in rule.content and '}}' in rule.content:
                    content_split = rule.content.split('{{')
                    for c in content_split:
                        if '}}' in c:
                            required_phrases_not_cleaned.add(c.split('}}')[0])

                    # remove the "required phrases" indicators from the content
                    rule_content = rule.content.replace('{{', '')
                    rule_content = rule_content.replace('}}', '')
                else:
                    rule_content = rule.content

                # ScanCode Toolkit removes punctuation (except + at the end of
                # a token) and superfluous whitespace.
                #
                # This should also be done when scanning files.
                tokens = rule_content.lower().split()
                rule_content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), tokens))).strip()

                if not rule_content.strip():
                    continue

                required_phrases = set()
                for c in required_phrases_not_cleaned:
                    content_tokens = c.lower().split()
                    required_content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), content_tokens))).strip()
                    required_phrases.add(required_content)

                if 'referenced_filenames' in rule:
                    for r in rule['referenced_filenames']:
                        required_phrases.add(r.lower())

                for sequence_length in sequence_lengths:
                    # store the token sequences
                    content = []

                    if extension == '.RULE':
                        if not is_clue:
                            rules_output_directory = rules_output_base_directory / str(sequence_length)
                            top_level_file = rules_output_base_directory / f'rules_{sequence_length}.yara'
                        else:
                            rules_output_directory = rules_output_base_directory / str(sequence_length)
                            top_level_file = rules_output_base_directory / f'clues_{sequence_length}.yara'

                    elif extension == '.LICENSE':
                        rules_output_directory = licenses_output_base_directory / str(sequence_length)
                        top_level_file = licenses_output_base_directory / f'licenses_{sequence_length}.yara'

                    out_name = rules_output_directory / pathlib.Path(f).with_suffix('.yara')

                    if sequence_length == 1:
                        # split the content, add to a set, ignore small (== slow) tokens
                        content_split = list(filter(lambda x: len(x) > 1, rule_content.split()))
                        content = list(set(content_split))
                    else:
                        # split the content and use a sliding window so there is always
                        # some overlap between the strings being added.
                        content_split = list(filter(lambda x: len(x) >= 1, rule_content.split()))
                        window = 0
                        content_tokens_seen = set()
                        while True:
                            content_token = " ".join(content_split[window:window+sequence_length]).strip()
                            if content_token not in content_tokens_seen:
                                if len(content_token) == 1:
                                    # if the last taken happens to be a single character
                                    # then add it to the previous token sequence, if that
                                    # one exists. If it doesn't, then this is a very bad
                                    # rule that should not exist.
                                    if content:
                                        content[len(content) - 1] += f" {content_token}"
                                else:
                                    content.append(content_token)
                                content_tokens_seen.add(content_token)
                            window += sequence_length
                            if window >= len(content_split):
                                break
                            window -= token_overlap

                    if content:
                        # The number of words, which is used to record the
                        # number of words that were matched
                        words = len(content_split)

                        # write the YARA file. A few values that end up in the YARA "meta"
                        # section need to be available as integers, so currently they are
                        # passed as separate parameters. This is quite ugly and should be
                        # refactored TODO
                        meta = {
                                'original': pathlib.Path(f).stem,
                                'origin': origin,
                               }

                        if extension == '.LICENSE':
                            meta['key'] = rule.metadata['key']

                        if is_clue:
                            meta['type'] = 'clue'

                        write_file(out_name, required_phrases, content,
                                   meta, rule_name, sequence_length, tags,
                                   len(rule_content.encode()), token_overlap, words)

                        # add an include statement to the top level file
                        with open(top_level_file, mode='a', encoding='utf-8') as top_level:
                            top_level.write(f'include "./{sequence_length}/{pathlib.Path(f).with_suffix('.yara')}"\n')

    for sequence_length in sequence_lengths:
        compiler = yara_x.Compiler()
        #compiler.new_namespace("scancode")
        compiler.add_include_dir(str(output_directory))

        top_level_file = (output_directory / f'{top_level_name}_{sequence_length}.yara').resolve()

        with open(top_level_file, mode='w', encoding='utf-8') as top_level:
            if rules_meta['rules']:
                top_level.write(f'include "./rules/rules_{sequence_length}.yara"\n')
                compiler.add_source(f'include "./rules/rules_{sequence_length}.yara"\n')
            if licenses_meta['licenses']:
                top_level.write(f'include "./licenses/licenses_{sequence_length}.yara"')
                compiler.add_source(f'include "./licenses/licenses_{sequence_length}.yara"')

        # compile the rules
        rules = compiler.build()

        # save the compiled rules into a separate file
        out_file = output_directory / f'{top_level_name}_{sequence_length}.yarac'
        with open(out_file, mode='wb') as top_level:
            rules.serialize_into(top_level)

    # now write the metadata from the rules and licenses to JSON files
    # so this information can be easily reused by other tools later
    # without needing access to the full ScanCode Toolkit license database
    rules_meta['count'] = len(rules_meta['rules'])
    with open(output_directory / 'rules_meta.json', mode='w', encoding='utf-8') as out:
        json.dump(rules_meta, out, indent=2)
    licenses_meta['count'] = len(licenses_meta['licenses'])
    with open(output_directory / 'licenses_meta.json', mode='w', encoding='utf-8') as out:
        json.dump(licenses_meta, out, indent=2)

if __name__ == "__main__":
    main()
