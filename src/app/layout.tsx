import type { Metadata } from 'next';
import './globals.css';

const SITE_URL = 'https://attack-path-visualizer-steel.vercel.app';
const PAGE_TITLE =
  'Attack Path Visualizer — Network Discovery & Attack Surface Analysis';
const PAGE_DESCRIPTION =
  'Client-side cybersecurity utility for parsing authentic Nmap XML scans, visualizing network topology, and auditing attack surface exposure.';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: PAGE_TITLE,
  description: PAGE_DESCRIPTION,
  openGraph: {
    type: 'website',
    url: '/',
    siteName: 'Attack Path Visualizer',
    title: PAGE_TITLE,
    description: PAGE_DESCRIPTION,
    images: [
      {
        url: '/og-preview.png',
        width: 1280,
        height: 640,
        alt: 'Attack Path Visualizer — Local-first Nmap XML analyzer with network topology, attack-surface analysis, and PDF/JSON reports',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: PAGE_TITLE,
    description: PAGE_DESCRIPTION,
    images: ['/og-preview.png'],
  },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark h-full">
      <body className="min-h-full bg-[#09090b] text-[#f4f4f5] antialiased selection:bg-[#34D399]/20 selection:text-[#34D399]">
        {children}
      </body>
    </html>
  );
}
