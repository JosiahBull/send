# Server

The backing server for the `send` system. Used both to server files to the frontend AND for handling
uploads, downloads, and moderation of uploaded content.

## Tracing

`RUST_LOG` controls compact stdout logs. Set `OTEL_EXPORTER_OTLP_ENDPOINT` to a
gRPC collector URL (for example, `http://localhost:4317`) to export logs and
traces. An empty or unset endpoint leaves stdout logging active. Use
`OTEL_SERVICE_NAME` to name the service and the standard
`OTEL_TRACES_SAMPLER` and `OTEL_TRACES_SAMPLER_ARG` settings to tune sampling.
