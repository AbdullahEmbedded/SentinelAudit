import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Pause, Play, ShieldCheck } from 'lucide-react';
import webm from '../assets/landing/cloud-background.webm';
import mp4 from '../assets/landing/cloud-background.mp4';
import poster from '../assets/landing/cloud-poster.webp';

const clouds = { webm, mp4, poster, label: 'cloud' };

export function Sky({ hideOnMobile = false, media = clouds }: { hideOnMobile?: boolean; media?: typeof clouds }) {
  const { webm, mp4, poster, label } = media;
  const video = useRef<HTMLVideoElement>(null);
  const [reduced, setReduced] = useState(() => !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
  const [hidden, setHidden] = useState(() => hideOnMobile && !!window.matchMedia?.('(max-width: 760px)').matches);
  const [playing, setPlaying] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const mobile = window.matchMedia?.('(max-width: 760px)');
    const query = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    const update = () => {
      setReduced(query.matches);
      setHidden(hideOnMobile && mobile.matches);
      setPlaying(false);
    };
    query?.addEventListener('change', update);
    if (hideOnMobile) mobile?.addEventListener('change', update);
    return () => {
      query?.removeEventListener('change', update);
      mobile?.removeEventListener('change', update);
    };
  }, [hideOnMobile]);

  if (hidden || reduced || failed) return null;
  return (
    <>
      <video ref={video} muted autoPlay loop playsInline aria-hidden="true" tabIndex={-1}
        poster={poster} onPlaying={() => setPlaying(true)}
        onPause={() => setPlaying(false)} onError={event => {
          // React propagates source errors even when another format is available.
          if (event.target === event.currentTarget) setFailed(true);
        }}>
        <source src={webm} type="video/webm" />
        <source src={mp4} type="video/mp4" onError={() => setFailed(true)} />
      </video>
      <button type="button" className="lp-motion" aria-label={(playing ? 'Pause ' : 'Play ') + label + ' motion'}
        onClick={() => {
          if (playing) video.current?.pause();
          else void video.current?.play().catch(() => setFailed(true));
        }}>
        {playing ? <Pause size={16} /> : <Play size={16} />}
      </button>
    </>
  );
}

export function Brand({ home = false, dashboard = false }: { home?: boolean; dashboard?: boolean }) {
  const mark = <><ShieldCheck aria-hidden="true" size={30} />SentinelAudit</>;
  return home || dashboard ? <Link className="lp-brand" to={dashboard ? "/dashboard" : "/"}>{mark}</Link> : <a className="lp-brand" href="#top">{mark}</a>;
}
