FROM data-fence-fabric-ccenv:2.5-amd64 AS builder

WORKDIR /chaincode
COPY . .
RUN go build -o /tmp/data-fence-contract .

FROM data-fence-fabric-baseos:2.5-amd64

COPY --from=builder /tmp/data-fence-contract /usr/local/bin/data-fence-contract
USER 500:500
EXPOSE 9999
ENTRYPOINT ["/usr/local/bin/data-fence-contract"]
HEALTHCHECK --interval=5s --timeout=2s --start-period=5s --retries=12 CMD ["/usr/local/bin/data-fence-contract", "healthcheck"]
