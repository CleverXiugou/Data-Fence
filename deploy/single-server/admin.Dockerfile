FROM public.ecr.aws/docker/library/docker:27-cli

LABEL org.opencontainers.image.title="Data-Fence administration tools"

RUN apk add --no-cache bash coreutils curl python3 su-exec
