import type { Metadata } from "next";
import { PortalConsole } from "../../components/PortalConsole";

export const metadata: Metadata = {
  title: "NovaVault Ops Console · MorphFlag",
  description: "Live B2B SaaS Operations Console protected by MorphFlag.",
};

export default function PortalPage() {
  return <PortalConsole />;
}
