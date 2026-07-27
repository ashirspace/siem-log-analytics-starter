# Windows Event Logs collector

Create a **Windows Event Logs** source. Define `SIEM_HOST`, `SIEM_API_KEY`, and
`BUFFER_PATH` as protected Windows service environment variables. Grant the Fluent Bit
service account permission to read the selected channels and write its buffer directory.
The database and filesystem queue preserve progress across service restarts.
