# Nginx collector

Set `SIEM_HOST`, `SIEM_API_KEY`, and `BUFFER_PATH` in the Fluent Bit service environment,
not on its command line. Make the environment file readable only by root. The collector
tails access logs, persists its offset and unsent chunks, retries indefinitely, verifies
TLS, and caps local buffering at 1 GB.
