# AuthChain
Library SDK for non-human streamable machine identities

# Implementation

Control flow of the testbed at the end of milestone 2. Every method shown is
implemented; "(stub)" marks behaviour the real service adds in milestone 3.
Design: [AuthChain design](https://apptio.atlassian.net/wiki/spaces/Tempo/pages/2214003011).

```
ENROLL  (operator / CI/CD; once per agent)

cmd/enroll
  --> POST /genesis  (api.GenesisRequest, TLS with the dev cert)
      --> cmd/streamauth: streamauth.handleGenesis
            --> SPIFFEID.Validate
            --> H7 one live stream per identity          (stub: not checked, no ledger)
            --> block.Origin{...}.Encode()                 approval fields empty
            --> origins[streamID] = origin                (stub: the ledger-to-be)
      <-- api.GenesisResponse{StreamID, Origin}
  --> block.NewGenesis(Origin: reply bytes)
  --> writeGenesis: genesis.crt, genesis.key (0600)


STARTUP  (first run of the client)

cmd/client
  --> stream.Open(cfg)
        --> readMinted(genesis.crt, genesis.key); block.VerifyGenesis
        --> holder.set(#0)                        streamauth calls present genesis over mTLS
        --> block.NewChildren(#0, Origin: genesis bytes)       mints #1 and #1R
        --> writeMinted: recovery.crt, recovery.key (0600)
                                        "writes the new twin before sending EXTEND"
        --> call POST /extend  (api.ExtendRequest)
            --> cmd/streamauth: streamauth.handleExtend
                  --> parent := handshake cert; block.Parse
                  --> HeadHash == parent.Hash()
                  --> block.Parse x2, VerifyChild x2, VerifyPair
                  --> store head, retire parent, H1, retry rule   (stub: none, no ledger)
                  --> approval "testbed", now; origins[id] = completed   (stub: fabricated)
            <-- api.ExtendResponse{Origin: completed}   ack; Origin for the next blocks
        --> holder.set(#1)
        --> delete genesis.key                    "retires #0 and deletes its key"
  --> s.HTTPClient()                              built in Open on the holder:
        --> holder.tlsConfig()                    GetClientCertificate reads the holder;
                                                  RootCAs = devRootCAs
        --> signingTransport


LOOP  (every -every seconds)

client.Post("/metrics", body)
  --> signingTransport.RoundTrip
        --> read body, SHA-384; clone request
        --> holder.current()
        --> streamsig.Sign(fields, headKey, now)
              --> signedBytes(fields, t, nonce)
              <-- "t=<time>,n=<nonce>,s=<signature>"
        --> set header Stream-Sig
        --> mTLS to cmd/server                    (server listens with devtls.ServerConfig)
              --> middleware.Wrap
                    --> cert from handshake       (L4 passthrough: no proxy)
                    --> read body (8 MB cap), SHA-384, restore
                    --> POST /verify  (api.VerifyRequest, TLS with the dev cert)
                        --> cmd/streamauth: streamauth.handleVerify
                              --> block.Parse(cert)
                              --> hash lookup, status gate, nonce, clock   (stub: none)
                              --> streamsig.Verify(fields, header, pub)
                                    --> parseValue; signedBytes
                        <-- api.VerifyResponse{allow, tenant, agent, tier, issuer}
                    --> allow: withIdentity(ctx)  (fork or reject: 401; call failed: 502)
                    --> handleMetrics: middleware.IdentityFrom; log; 204
  <-- 204 No Content


STATUS  (a query, any time)

  --> call POST /status  (api.StatusRequest)
      --> cmd/streamauth: streamauth.handleStatus
            --> origins[streamID]; status pending or active
      <-- api.StatusResponse{Status, Origin}


NOT YET

later run of the client   Open finds no genesis.key and fails;
                          ACTIVATE on recovery.crt/.key is milestone 5
rotation every 9 min      hold requests, NewChildren(head, Origin: head's bytes),
                          EXTEND, switch on ack                          (milestone 4)
ledger                    replaces the origins map; hash lookup, status gate
                          (halted / held / stale / pending), nonce set,
                          H1..H7, S1..S11                                (milestone 3)
```

## Running the testbed

Four terminals, in this order:

```
go run ./cmd/streamauth
go run ./cmd/server
go run ./cmd/enroll -dir ./state
go run ./cmd/client -dir ./state
```

The client logs `post: 204 No Content` every five seconds; the server logs the
tenant and agent of each post.
## Development TLS files

`testdata/dev-server.crt` and `testdata/dev-server.key` are not committed: the
repository's vault workflow rejects private keys. The programs and the TLS
tests load both, and the certificate must equal the `devRootPEM` constant in
`stream/devroot.go`, which the client pins. Until the testbed moves to an
environment with real certificates, generate a self-signed ML-DSA-65
certificate for `127.0.0.1` and `localhost`, write it to those two paths, and
paste the certificate PEM over `devRootPEM`.
