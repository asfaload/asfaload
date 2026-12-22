# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1](https://github.com/rbauduin/asfaload/compare/v0.1.0...v0.1.1) - 2026-12-22

### Added

- *(common)* release trigger change
- *(common)* add is_inside_project

### Fixed

- *(rest-api)* remove parent dirs created by a failed registration
- *(signers_file)* only propose signers updates in a project directory
- *(signers_file)* refuse nested project registration

### Other

- Merge pull request #2 from rbauduin/featuer_test_branch
- *(rest-api)* reject nested project registration through the REST API
- *(signers_file)* make write_valid_signers_file crate-private
