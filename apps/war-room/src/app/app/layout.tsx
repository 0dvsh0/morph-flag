import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./kestrel.css";

export const metadata: Metadata = {
  title: "Kestrel Ops · Enterprise Customer & Operations Portal",
  description: "Enterprise customer directory, service credentials, and AI operations assistant.",
};

export default function KestrelAppLayout({ children }: { children: ReactNode }) {
  return <div className="kestrel-root">{children}</div>;
}
