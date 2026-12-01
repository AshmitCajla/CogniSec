# Third-party notices

CogniSecure 2.0.0-rc2 includes these components, under their own licences. `scripts/inventory.py` made this list
from what each package says about itself, so it can be incomplete or wrong. It is **not legal advice**, and it
does not clear anything for distribution. Each package's full licence text ships with the package, or is in its
source.

## Before you distribute this

- **The project itself has no licence.** Only its owner can choose one. Until then, others have no clear
  permission to use, change or share it. **Distribution is BLOCKED.**
- **Scapy (GPL-2.0-only) is no longer in the product or the image.** 2.0.0-rc1 and earlier import it and
  include it in their images. Anyone sharing those versions needs legal advice about them. Scapy is
  still a **development and test tool** (`requirements.txt`, `tests/`). The test code imports it, and the
  source ZIP includes that test code but not Scapy itself. **Ask a lawyer whether that affects your choice of licence.**
- **The image contains Debian programs under the GPL and LGPL** (95 packages mention the GPL family; see below). They are
  separate programs, but sharing the image can bring obligations, such as offering their source code. Ask a
  lawyer.
- Datasets, recordings and the demo model have their own terms. See
  [DATASET_METHODOLOGY](docs/DATASET_METHODOLOGY.md).

## Python packages in the image (62)

| Package | Version | Licence |
|---|---|---|
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| bcrypt | 5.0.0 | Apache Software License |
| certifi | 2026.11.20 | Mozilla Public License 2.0 (MPL 2.0) |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.3 | MIT |
| click | 8.5.1 | BSD-3-Clause |
| cloudpickle | 3.1.3 | BSD-3-Clause |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| fastapi | 0.165.0 | MIT |
| filelock | 4.3.2 | MIT |
| flatbuffers | 25.12.19 | Apache Software License |
| fsspec | 2026.9.0 | BSD-3-Clause |
| h11 | 0.16.0 | MIT License |
| httptools | 0.9.0 | MIT |
| idna | 3.20 | BSD-3-Clause |
| imbalanced-learn | 0.14.2 | MIT License |
| Jinja2 | 3.1.6 | BSD License |
| joblib | 1.6.0 | BSD-3-Clause |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| ml_dtypes | 0.7.0 | Apache-2.0 |
| mpmath | 1.3.0 | BSD License |
| NetfilterQueue | 1.1.0 | MIT License |
| networkx | 3.7 | BSD-3-Clause |
| numpy | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 |
| onnx | 1.23.2 | Apache-2.0 |
| onnx-ir | 1.1.0 | Apache-2.0 |
| onnxruntime | 1.32.0 | MIT License |
| onnxscript | 0.7.2 | MIT License |
| opentelemetry-api | 1.45.2 | Apache-2.0 |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pandas | 3.1.1 | BSD-3-Clause |
| pip | 25.0.1 | MIT License |
| prometheus_client | 0.26.0 | Apache-2.0 AND BSD-2-Clause |
| protobuf | 7.36.2 | 3-Clause BSD License |
| pyarrow | 26.0.1 | Apache-2.0 |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic_core | 2.50.5 | MIT |
| PyJWT | 2.15.1 | MIT |
| python-dateutil | 4.0.0 | BSD-3-Clause |
| python-dotenv | 1.2.4 | BSD-3-Clause |
| PyYAML | 6.0.4 | MIT License |
| redis | 8.2.0 | MIT |
| requests | 2.34.2 | Apache Software License |
| scikit-learn | 1.7.2 | BSD-3-Clause |
| scipy | 1.18.1 | BSD License |
| setuptools | 84.2.1 | MIT |
| sklearn-compat | 0.1.6 | BSD License |
| starlette | 1.10.0 | BSD-3-Clause |
| sympy | 1.14.0 | BSD License |
| threadpoolctl | 3.8.0 | BSD-3-Clause |
| torch | 2.15.0+cpu | Apache-2.0 AND Apache-2.0 WITH LLVM-exception AND BSD-2-Clause AND BSD-3-Clause AND BSL-1.0 AND ISC AND MIT AND Zlib |
| typing-inspection | 0.4.5 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| tzdata | 2026.6 | Apache-2.0 |
| urllib3 | 2.8.0 | MIT |
| uvicorn | 0.55.0 | BSD-3-Clause |
| uvloop | 0.23.0 | Apache Software License; MIT License |
| watchfiles | 1.3.0 | MIT License |
| websockets | 17.4 | BSD-3-Clause |

## Packages built into the web console (43)

| Package | Version | Licence |
|---|---|---|
| commander | 7.2.0 | MIT |
| d3 | 7.9.0 | ISC |
| d3-array | 3.2.4 | ISC |
| d3-axis | 3.0.0 | ISC |
| d3-brush | 3.0.0 | ISC |
| d3-chord | 3.0.1 | ISC |
| d3-color | 3.1.0 | ISC |
| d3-contour | 4.0.2 | ISC |
| d3-delaunay | 6.0.4 | ISC |
| d3-dispatch | 3.0.1 | ISC |
| d3-drag | 3.0.0 | ISC |
| d3-dsv | 3.0.1 | ISC |
| d3-ease | 3.0.1 | BSD-3-Clause |
| d3-fetch | 3.0.1 | ISC |
| d3-force | 3.0.0 | ISC |
| d3-format | 3.1.2 | ISC |
| d3-geo | 3.1.1 | ISC |
| d3-hierarchy | 3.1.2 | ISC |
| d3-interpolate | 3.0.1 | ISC |
| d3-path | 3.1.0 | ISC |
| d3-polygon | 3.0.1 | ISC |
| d3-quadtree | 3.0.1 | ISC |
| d3-random | 3.0.1 | ISC |
| d3-scale | 4.0.2 | ISC |
| d3-scale-chromatic | 3.1.0 | ISC |
| d3-selection | 3.0.0 | ISC |
| d3-shape | 3.2.0 | ISC |
| d3-time | 3.1.0 | ISC |
| d3-time-format | 4.1.0 | ISC |
| d3-timer | 3.0.1 | ISC |
| d3-transition | 3.0.1 | ISC |
| d3-zoom | 3.0.0 | ISC |
| delaunator | 5.1.0 | ISC |
| iconv-lite | 0.6.3 | MIT |
| internmap | 2.0.3 | ISC |
| js-tokens | 4.0.0 | MIT |
| loose-envify | 1.4.0 | MIT |
| react | 18.3.1 | MIT |
| react-dom | 18.3.1 | MIT |
| robust-predicates | 3.0.3 | Unlicense |
| rw | 1.3.3 | BSD-3-Clause |
| safer-buffer | 2.1.2 | MIT |
| scheduler | 0.23.2 | MIT |

## Debian packages in the image (112)

Licences come from each package's copyright file. Where that file is not in a standard format, the list
only shows which licences it mentions.

| Package | Version | Licence |
|---|---|---|
| adduser | 3.152 | GPL-2+ |
| apt | 3.0.4 | BSD-3-clause; Expat; GPL-2; GPL-2+; GPL-2+ and curl; curl |
| base-files | 13.8+deb13u8 | GPL-2+; verbatim |
| base-passwd | 3.6.7 | GPL-2; public-domain |
| bash | 5.2.37-2+b10 | BSD-4-clause-UC; BSD-4-clause-UC and MIT-like; GFDL-NIV-1.3; GPL-2+; GPL-3+; GPL-3+ with Bison exception; Latex2e; MIT-like; permissive |
| bsdutils | 1:2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| ca-certificates | 20250419+deb13u1 | GPL-2+; MPL-2.0 |
| coreutils | 9.7-3 | BSD-4-clause-UC; FSFULLR; GFDL-NIV-1.3; GPL-3+; GPL-3+ and BSD-4-clause-UC; GPL-3+ and ISC; ISC |
| dash | 0.5.12-12 | BSD-3-Clause; BSD-3-clause; GPL-2+; public-domain |
| debconf | 1.5.91 | BSD-2-clause |
| debian-archive-keyring | 2025.1 | mentions GPL |
| debianutils | 5.23.2 | GPL-2+; SMAIL-GPL; public-domain |
| diffutils | 1:3.10-4 | FSFAP; FSFULLR; GFDL-NIV-1.3; GPL-2+; GPL-3+; GPL-3+ and FSFULLR; GPL-3+ with autoconf exception; GPL-3+ with texinfo exception; LGPL-2.0+; LGPL-2.1+; LGPL-3.0+; LGPL-3.0+ or GPL-2+; X11; public-domai |
| dpkg | 1.22.22 | GPL-2+; public-domain-s-s-d |
| findutils | 4.10.0-3 | BSD-3-clause; BSD-3-clause or GPL-3+; BSD-3-clause or LGPL-2.1+; BSD-3-clause or LGPL-3+; FSFAP; FSFULLR; FSFULLR or GPL or LGPL; GFDL-NIV-1.3+; GFDL-NIV-1.3+ or GFDL-NIV-1.3+; GPL; GPL with automake  |
| gcc-14-base | 14.2.0-19 | mentions BSD; mentions GPL; mentions LGPL |
| grep | 3.11-4+b1 | GPL-3+ |
| gzip | 1.13-1+deb13u1 | FSF-manpages; GFDL-1.3+-no-invariant; GPL-3+ |
| hostname | 3.25 | GPL-2 |
| init-system-helpers | 1.69~deb13u1 | BSD-3-clause; GPL-2+ |
| iproute2 | 6.15.0-1 | GPL-2 |
| libacl1 | 2.3.2-2+b1 | GPL-2+; LGPL-2+ |
| libapt-pkg7.0 | 3.0.4 | BSD-3-clause; Expat; GPL-2; GPL-2+; GPL-2+ and curl; curl |
| libattr1 | 1:2.5.2-3 | GPL-2+; LGPL-2+ |
| libaudit-common | 1:4.0.2-2+deb13u1 | GPL-2; LGPL-2.1 |
| libaudit1 | 1:4.0.2-2+deb13u1 | GPL-2; LGPL-2.1 |
| libblkid1 | 2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| libbpf1 | 1:1.5.0-3 | BSD-2-Clause; BSD-3-Clause; GPL-2 with Linux-syscall-note exception; GPL-2 with Linux-syscall-note exception OR BSD-3-Clause; GPL-2+; GPL-2.0; LGPL-2.1; LGPL-2.1 or BSD-2-Clause |
| libbsd0 | 0.12.2-2 | BSD-2-clause; BSD-2-clause-NetBSD; BSD-2-clause-author; BSD-2-clause-verbatim; BSD-3-clause; BSD-3-clause-John-Birrell; BSD-3-clause-Regents; BSD-3-clause-Regents and BSD-2-clause-NetBSD; BSD-3-clause |
| libbz2-1.0 | 1.0.8-6 | BSD-variant; GPL-2 |
| libc-bin | 2.41-12+deb13u5 | BSD-2-clause; BSD-2-clause or GPL-2; BSD-3-clause-Berkeley; BSD-3-clause-Berkeley and BSD-3-clause-WIDE; BSD-3-clause-Berkeley and DEC; BSD-3-clause-Berkeley and DEC and IBM and ISC; BSD-3-clause-Berk |
| libc6 | 2.41-12+deb13u5 | BSD-2-clause; BSD-2-clause or GPL-2; BSD-3-clause-Berkeley; BSD-3-clause-Berkeley and BSD-3-clause-WIDE; BSD-3-clause-Berkeley and DEC; BSD-3-clause-Berkeley and DEC and IBM and ISC; BSD-3-clause-Berk |
| libcap-ng0 | 0.8.5-4+b1 | GPL-2+; GPL-3; LGPL-2.1+ |
| libcap2 | 1:2.75-10+deb13u1+b3 | BSD-3-clause; BSD-3-clause or GPL-2; BSD-3-clause or GPL-2+; GPL-2; GPL-2+ |
| libcap2-bin | 1:2.75-10+deb13u1+b3 | BSD-3-clause; BSD-3-clause or GPL-2; BSD-3-clause or GPL-2+; GPL-2; GPL-2+ |
| libcom-err2 | 1.47.2-3+b12 | 0BSD; Apache-2; BSD-3-Clause; BSD-3-Clause-Variant; BSD-4-Clause-CMU; Expat; GPL or MIT-US-export; GPL-2; GPL-2+; GPL-2+ with Texinfo exception; ISC; Kazlib; LGPL-2; Latex2e |
| libcrypt1 | 1:4.4.38-1 | mentions BSD; mentions GPL; mentions LGPL |
| libdb5.3t64 | 5.3.28+dfsg2-9 | Artistic or BSD-3-clause; BSD-3-clause; BSD-3-clause-fjord; GPL; GPL or Artistic; GPL-3; MIT-old; Ms-PL; Sleepycat; Sleepycat and BSD-3-clause; TCL-like; X11; zlib |
| libdbus-1-3 | 1.16.2-2 | AFL-2.1; BSD-3-clause; BSD-3-clause and BSD-3-clause-generic; BSD-3-clause-generic; Expat; GPL-2+; GPL-2+ or AFL-2.1, and Expat and Tcl-BSDish; LGPL-2.1+; Tcl-BSDish; g10-permissive |
| libdebconfclient0 | 0.280 | BSD-2-Clause; BSD-2-clause; GPL-2+ |
| libedit2 | 3.1-20250104-1 | BSD-3-clause |
| libelf1t64 | 0.192-4 | BSD-2-clause; GFDL-NIV-1.3; GPL-3+; GPL-3+ with Bison exception; LGPL-2.1+; LGPL-3+ or GPL-2+ |
| libffi8 | 3.4.8-2 | Expat; GPL; GPL-2+; GPL-3+; MPL-1.1 or GPL-2+ or LGPL-2.1+; X11; public-domain |
| libgcc-s1 | 14.2.0-19 | mentions BSD; mentions GPL; mentions LGPL |
| libgdbm6t64 | 1.24-2 | GFDL-NIV-1.3+; GPL-2+; GPL-3+ |
| libgmp10 | 2:6.3.0+dfsg-3 | GPL-2+; GPL-2+ or LGPL-3+; GPL-3+; GPL-3+ with Bison exception; LGPL-3+ |
| libgssapi-krb5-2 | 1.21.3-5+deb13u2 | mentions BSD; mentions GPL; mentions MIT |
| libhogweed6t64 | 3.10.1-1 | Expat; GAP; GPL-2; GPL-2+; GPL-3+ with Autoconf exception; LGPL-2+; LGPL-3+; LGPL-3+ or GPL-2+; public-domain |
| libjansson4 | 2.14-2+b3 | Expat |
| libk5crypto3 | 1.21.3-5+deb13u2 | mentions BSD; mentions GPL; mentions MIT |
| libkeyutils1 | 1.6.3-6 | GPL-2+; LGPL-2+ |
| libkrb5-3 | 1.21.3-5+deb13u2 | mentions BSD; mentions GPL; mentions MIT |
| libkrb5support0 | 1.21.3-5+deb13u2 | mentions BSD; mentions GPL; mentions MIT |
| liblastlog2-2 | 2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| liblz4-1 | 1.10.0-4 | BSD-2-clause; BSD-2-clause or GPL-2+; GPL-2+ |
| liblzma5 | 5.8.1-1+deb13u2 | 0BSD; FSFUL; FSFULLR; GPL-2+; GPL-3.0-or-later-WITH-Autoconf-exception-macro; LGPL-2.1+; PD; PD-debian; noderivs; none; permissive-nowarranty |
| libmd0 | 1.1.0-2+b1 | BSD-2-clause; BSD-2-clause-NetBSD; BSD-3-clause; BSD-3-clause-Aaron-D-Gifford; Beerware; ISC; public-domain-md4; public-domain-md5; public-domain-sha1 |
| libmnl0 | 1.0.5-3 | GPL-2+; LGPL-2.1 |
| libmount1 | 2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| libncursesw6 | 6.5+20250216-2 | BSD-3-clause; MIT/X11; X11 |
| libnetfilter-queue1 | 1.0.5-4+b1 | GPL-2+ |
| libnettle8t64 | 3.10.1-1 | Expat; GAP; GPL-2; GPL-2+; GPL-3+ with Autoconf exception; LGPL-2+; LGPL-3+; LGPL-3+ or GPL-2+; public-domain |
| libnfnetlink0 | 1.0.2-3 | GPL-2.0+ |
| libnftables1 | 1.1.3-1 | CC-BY-SA-4.0; GPL-2; GPL-2+ |
| libnftnl11 | 1.2.9-1 | GPL-2; GPL-2+ |
| libpam-modules | 1.7.0-5 | BSD-3-clause or GPL; BSD-tcp_wrappers; Beerware; GPL-2; GPL-2+; GPL-3; GPL-3+ with Bison exception; LGPL-2+; public-domain |
| libpam-modules-bin | 1.7.0-5 | BSD-3-clause or GPL; BSD-tcp_wrappers; Beerware; GPL-2; GPL-2+; GPL-3; GPL-3+ with Bison exception; LGPL-2+; public-domain |
| libpam-runtime | 1.7.0-5 | BSD-3-clause or GPL; BSD-tcp_wrappers; Beerware; GPL-2; GPL-2+; GPL-3; GPL-3+ with Bison exception; LGPL-2+; public-domain |
| libpam0g | 1.7.0-5 | BSD-3-clause or GPL; BSD-tcp_wrappers; Beerware; GPL-2; GPL-2+; GPL-3; GPL-3+ with Bison exception; LGPL-2+; public-domain |
| libpcap0.8t64 | 1.10.5-2 | mentions BSD; mentions MIT |
| libpcre2-8-0 | 10.46-1~deb13u3 | BSD-2-clause; BSD-3-clause; BSD-3-clause-Cambridge with BINARY LIBRARY-LIKE PACKAGES exception; X11; public-domain |
| libreadline8t64 | 8.2-6 | GFDL-NIV-1.3+; GPL-2+; GPL-3; GPL-3+; ISC-no-attribution |
| libseccomp2 | 2.6.0-2 | LGPL-2.1 |
| libselinux1 | 3.8.1-1 | GPL-2; public-domain |
| libsemanage-common | 3.8.1-1 | GPL-2; LGPL-2.1+ |
| libsemanage2 | 3.8.1-1 | GPL-2; LGPL-2.1+ |
| libsepol2 | 3.8.1-1 | GPL-2; GPL-2+; LGPL-2.1+; Zlib |
| libsmartcols1 | 2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| libsqlite3-0 | 3.46.1-7+deb13u2 | GPL-2+; public-domain |
| libssl3t64 | 3.5.9-1~deb13u1 | Apache-2.0; Artistic; Artistic or GPL-1+; GPL-1+ |
| libstdc++6 | 14.2.0-19 | mentions BSD; mentions GPL; mentions LGPL |
| libsystemd0 | 257.13-1~deb13u1 | CC0-1.0; Expat; GPL-2 with Linux-syscall-note exception; GPL-2+; LGPL-2.1+; public-domain |
| libtinfo6 | 6.5+20250216-2 | BSD-3-clause; MIT/X11; X11 |
| libtirpc-common | 1.3.6+ds-1 | BSD-2-Clause; BSD-3-Clause; BSD-4-Clause; GPL-2; LGPL-2.1+; PERMISSIVE; __AUTO_PERMISSIVE__ |
| libtirpc3t64 | 1.3.6+ds-1 | BSD-2-Clause; BSD-3-Clause; BSD-4-Clause; GPL-2; LGPL-2.1+; PERMISSIVE; __AUTO_PERMISSIVE__ |
| libudev1 | 257.13-1~deb13u1 | CC0-1.0; Expat; GPL-2 with Linux-syscall-note exception; GPL-2+; LGPL-2.1+; public-domain |
| libuuid1 | 2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| libxtables12 | 1.8.11-2 | Artistic; GPL-2; GPL-2+; custom |
| libxxhash0 | 0.8.3-2 | BSD-2-clause; BSD-2-clause or GPL-2+; GPL-2+ |
| libzstd1 | 1.5.7+dfsg-1+deb13u1 | BSD-3-clause; BSD-3-clause or GPL-2; Expat; GPL-2; zlib |
| login | 1:4.16.0-2+really2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| login.defs | 1:4.17.4-2+deb13u1 | BSD-3-clause; GPL-1; GPL-2+ |
| mawk | 1.3.4.20250131-1 | CC-BY-3.0; GPL-2.0-only; X11 |
| mount | 2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| ncurses-base | 6.5+20250216-2 | BSD-3-clause; MIT/X11; X11 |
| ncurses-bin | 6.5+20250216-2 | BSD-3-clause; MIT/X11; X11 |
| netbase | 6.5 | GPL-2 |
| nftables | 1.1.3-1 | CC-BY-SA-4.0; GPL-2; GPL-2+ |
| openssl | 3.5.9-1~deb13u1 | Apache-2.0; Artistic; Artistic or GPL-1+; GPL-1+ |
| openssl-provider-legacy | 3.5.9-1~deb13u1 | Apache-2.0; Artistic; Artistic or GPL-1+; GPL-1+ |
| passwd | 1:4.17.4-2+deb13u1 | BSD-3-clause; GPL-1; GPL-2+ |
| perl-base | 5.40.1-6+deb13u1 | Artistic; Artistic or GPL-1+; Artistic or GPL-1+ or Artistic-dist; Artistic-2; Artistic-dist; BSD-3-clause; BSD-3-clause-GENERIC; BSD-3-clause-with-weird-numbering; BSD-4-clause-POWERDOG; BZIP; CC0-1. |
| readline-common | 8.2-6 | GFDL-NIV-1.3+; GPL-2+; GPL-3; GPL-3+; ISC-no-attribution |
| sed | 4.9-2+deb13u1 | BSD-4-clause-UC; BSL-1; GFDL-NIV-1.3+; GPL-3+; GPL-3+ and ISC; ISC; X11; pcre |
| sqv | 1.3.0-3+b2 | LGPL-2.0-or-later |
| sysvinit-utils | 3.14-4 | GPL-2.0; GPL-2.0+; GPL-3.0; LGPL-2.1+ |
| tar | 1.35+dfsg-3.1 | GPL-2+; GPL-3+; GPL-3+ with Bison exception; LGPL-2.1+; LGPL-3+ |
| tcpdump | 4.99.5-2 | mentions BSD; mentions MIT |
| tini | 0.19.0-3+b8 | Expat |
| tzdata | 2026f-0+deb13u1 | public-domain |
| util-linux | 2.41.5-0+deb13u1 | BSD-2-clause; BSD-3-clause; BSD-4-clause; BSLA; Expat; GPL-2; GPL-2+; GPL-3+; ISC; LGPL; LGPL-2+; LGPL-2.1+; LGPL-3+; public-domain |
| zlib1g | 1:1.3.dfsg+really1.3.1-1+deb13u1 | Zlib |
