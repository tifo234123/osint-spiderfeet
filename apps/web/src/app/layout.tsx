import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { NavRail } from "@/components/nav-rail";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "OSINT-SpiderFeet", template: "%s · OSINT-SpiderFeet" },
  description: "Breach and dark-web intelligence for authorized defensive security teams.",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = {
  themeColor: "#070b12",
  colorScheme: "dark",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-dvh font-sans antialiased">
        <div className="flex min-h-dvh flex-col md:flex-row">
          <NavRail />
          <main className="min-w-0 flex-1">{children}</main>
        </div>
      </body>
    </html>
  );
}
