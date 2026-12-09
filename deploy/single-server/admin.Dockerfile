FROM public.ecr.aws/docker/library/docker:27-cli

RUN apk add --no-cache bash coreutils curl python3 su-exec

COPY deploy/single-server/admin-entrypoint.sh /usr/local/bin/data-fence-admin-entrypoint
RUN chmod 755 /usr/local/bin/data-fence-admin-entrypoint

ENTRYPOINT ["/usr/local/bin/data-fence-admin-entrypoint"]
