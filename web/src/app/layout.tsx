import type { Metadata } from "next";
import "./globals.css";
import Footer from "../components/Footer";
import TopNav from "../components/TopNav";

export const metadata: Metadata = {
  title: "htgoose",
  description: "Glidein provisioning for HTCondor",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <div className="page-wrap">
          <header className="topbar">
            <h1>
              <a href="/" style={{ color: "inherit", textDecoration: "none" }}>
                htgoose
              </a>
            </h1>
            <TopNav />
          </header>
          <main>{children}</main>
          <Footer />
        </div>
      </body>
    </html>
  );
}
