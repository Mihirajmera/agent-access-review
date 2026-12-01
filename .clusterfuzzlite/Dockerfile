# Base image pinned by digest; Dependabot proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:febf673cdf02b4bce82d4fcc62e3fefcb3a8699e120f89ed65337a7c47782daa
COPY . $SRC/agent-access-review
WORKDIR $SRC/agent-access-review
COPY .clusterfuzzlite/build.sh $SRC/
