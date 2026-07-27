# Linux system-log collector

Create a **Linux system logs** source and store its key in the Fluent Bit systemd
environment file with mode `0600`. Set `BUFFER_PATH=/var/lib/fluent-bit/abp-siem` on a
persistent filesystem. The supplied configuration resumes after restarts and retries
network failures without dropping the local queue.
