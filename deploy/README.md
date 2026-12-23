# Deployment draft

Not deployed. Checklist before first deploy (#19, #20, #2):

- Choose public hostname, DNS, SWAG/reverse-proxy config with
  hybrid TLS key exchange where supported.
- Register OIDC client with the provider (confidential, PKCE,
  redirect `/ui/callback`, groups scope).
- Run `musecutor-keygen` in the ceremony, back up seeds, put
  master token in the vault, hash in server config.
- Prove vault substitution reaches the public endpoint (#2).
- Executors: private network only until channel auth (#15) or
  executor-initiated channel (#100) lands.
