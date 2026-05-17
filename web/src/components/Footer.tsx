// Footer mirrors golang-htcondor's attribution panel: CHTC (clickable),
// Morgridge, UW-Madison. SVGs live under public/logos/ — same files
// the reference frontend ships. Don't redesign without checking with
// CHTC about logo-usage rules.

export default function Footer() {
  return (
    <footer className="site-footer">
      <div className="site-footer-inner">
        <p className="site-footer-text">
          htgoose is developed at the{" "}
          <a href="https://chtc.cs.wisc.edu/" target="_blank" rel="noopener noreferrer">
            Center for High Throughput Computing
          </a>{" "}
          at the University of Wisconsin–Madison and the Morgridge Institute for Research.
        </p>
        <div className="site-footer-logos">
          <a href="https://chtc.cs.wisc.edu/" target="_blank" rel="noopener noreferrer" aria-label="CHTC">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/logos/CHTC_Logo_Full_Color.svg" alt="CHTC" className="logo-chtc" />
          </a>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logos/Morgridge_Logo.svg" alt="Morgridge Institute for Research" className="logo-morgridge" />
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logos/UW_Crest.svg" alt="University of Wisconsin–Madison" className="logo-uw" />
        </div>
      </div>
    </footer>
  );
}
