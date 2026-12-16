# How to Contribute

We welcome patches and contributions to this project.

## Before You Begin

### Sign our Contributor License Agreement

Contributions require a [Contributor License Agreement](https://cla.developers.google.com/about)
(CLA). You (or your employer) retain copyright; this simply grants permission to use and
redistribute your contributions as part of the project. If you or your employer already signed the
Google CLA for another project, you don't need to sign it again.

Check or sign agreements at <https://cla.developers.google.com/>.

### Review our Community Guidelines

This project follows
[Google's Open Source Community Guidelines](https://opensource.google/conduct/).

## Contribution Process

### Code Reviews

All submissions (including from project members) go through GitHub pull requests. See
[GitHub Help](https://help.github.com/articles/about-pull-requests/) for details.

### File Headers and Presubmit Checks

Put the Apache 2.0 copyright header (with the current 4-digit year, `20xx`) at the top of every new
source, header, build, script, web, and config file:

```c
/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
```

Before opening a PR, run presubmit from the repo root (needs NCS v2.9.0 for `compliance`, `native`,
and `apps`):

```sh
./tools/presubmit.sh
```

Without NCS installed, run at least headers, host unit/sanitizer tests, and GCC static analysis:

```sh
./tools/presubmit.sh --stage headers --stage host --stage analyzer
```
