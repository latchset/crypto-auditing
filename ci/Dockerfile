FROM --platform=linux/amd64 registry.fedoraproject.org/fedora-minimal:45

MAINTAINER Daiki Ueno <dueno@redhat.com>

ARG dnfflags="--setopt install_weak_deps=False"

RUN dnf -y update
RUN dnf install $dnfflags -y cargo clang clippy gzip kernel-devel libbpf-devel llvm-devel rustfmt sudo tar
# For the kernel tests (ci/test-kernel.sh)
RUN dnf install $dnfflags -y busybox dpkg file kmod procps-ng qemu-system-x86-core virtiofsd virtme-ng zstd
RUN dnf clean all
