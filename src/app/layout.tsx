import type { Metadata } from "next";
import { Inter, Fragment_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({
  variable: "--font-inter",
  subsets: ["latin"],
});

const fragmentMono = Fragment_Mono({
  variable: "--font-fragment-mono",
  subsets: ["latin"],
  weight: "400",
});

export const metadata: Metadata = {
  metadataBase: new URL("https://www.startd.app"),
  title: "Startd Lab — Receiptd Policy Simulation",
  description:
    "Browser-side simulation of Receiptd's PreToolUse policy gate: watch a hooked tool call block with exit 2, check a receipt, and trip tamper detection on a one-byte change.",
  alternates: {
    canonical: "/lab",
  },
  openGraph: {
    title: "Startd Lab — Receiptd Policy Simulation",
    description:
      "Browser-side simulation of Receiptd's PreToolUse policy gate with sorted-key JSON receipts and one-byte tamper detection.",
    url: "https://www.startd.app/lab",
    siteName: "Startd Lab",
    images: [
      {
        url: "/og-sandbox.png",
        width: 1280,
        height: 800,
        alt: "Receiptd browser policy simulation interface",
      },
    ],
    type: "website",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className={`${inter.variable} ${fragmentMono.variable} antialiased bg-[#ebeff5] text-[#242426]`}>
        {children}
      </body>
    </html>
  );
}

