import type { TelemetryEvent } from "./schemas.js";

export interface TelemetrySink {
  emit(event: TelemetryEvent): void;
}

export class NoopTelemetrySink implements TelemetrySink {
  emit(_event: TelemetryEvent): void {
    // Intentionally empty: used by pure unit tests and offline tooling.
  }
}

/** Telemetry must never add an error path to the request path. */
export function safeEmit(sink: TelemetrySink | undefined, event: TelemetryEvent): void {
  if (!sink) return;
  try {
    sink.emit(event);
  } catch {
    // Drop telemetry failures by design.
  }
}

export type TelemetryListener = (event: TelemetryEvent) => void;
