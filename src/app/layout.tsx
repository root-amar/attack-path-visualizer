import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'Attack Path Visualizer — Network Discovery & Attack Surface Analysis',
  description:
    'Client-side cybersecurity utility for parsing authentic Nmap XML scans, visualizing network topology, and auditing attack surface exposure.',
  icons: {
    icon: '/favicon.ico',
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
