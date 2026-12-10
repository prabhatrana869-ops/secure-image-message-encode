import type { ReactNode } from "react";

export function ToolLayout({ eyebrow, title, description, children }: { eyebrow: string; title: string; description: string; children: ReactNode }) {
  return <div className="min-h-screen bg-ink text-white">
    <header className="site-header">
      <a className="brand" href="/" aria-label="Pixel Secret home"><span className="brand-icon">P</span><span>PIXEL SECRET <b>2.0</b></span></a>
      <nav aria-label="Main navigation">
        <a href="/">Home</a><a href="/#encode">Encode</a><a href="/#decode">Decode</a><a href="/text-encrypt">Text Encrypt</a><a href="/qr-generator">QR Studio</a>
      </nav>
      <span className="private-mark"><i /> LOCAL &amp; PRIVATE</span>
    </header>
    <main className="tool-main section-wrap">
      <div className="tool-intro"><p className="eyebrow">{eyebrow} <span>·</span> BROWSER-BASED</p><h1>{title}</h1><p>{description}</p></div>
      {children}
    </main>
    <footer className="site-footer"><a className="brand" href="/"><span className="brand-icon">P</span><span>PIXEL SECRET <b>2.0</b></span></a><span>Private by design · Processed on your device</span></footer>
  </div>;
}