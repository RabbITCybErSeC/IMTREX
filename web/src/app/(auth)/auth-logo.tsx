import { useState } from "react";

import Image from "next/image";

export function AuthBrandPanel() {
  return (
    <div className="hidden flex-col items-center justify-center bg-[radial-gradient(circle,#112343,#050a17_65%)] text-white lg:flex lg:w-1/3">
      <AuthLogo />
      <span className="mt-7 pl-[0.28em] font-bold text-[32px] tracking-[0.28em]">IMTREX</span>
    </div>
  );
}

export function AuthLogo() {
  const [isFlipped, setIsFlipped] = useState(false);

  return (
    <button
      type="button"
      aria-label="Flip IMTREX logo"
      aria-pressed={isFlipped}
      onClick={() => setIsFlipped(!isFlipped)}
      className="group/logo relative mx-auto grid size-16 cursor-pointer place-items-center rounded-full focus-visible:outline-2 focus-visible:outline-offset-4 lg:size-80 lg:border lg:border-white/10"
    >
      <span className="pointer-events-none absolute hidden size-60 rounded-full border border-current/20 border-t-cyan-400 motion-safe:transition-transform motion-safe:duration-500 motion-safe:group-aria-pressed/logo:rotate-180 motion-safe:group-hover/logo:rotate-90 lg:block" />
      <Image
        src="/logo.svg"
        alt=""
        width={160}
        height={160}
        className="size-16 group-hover/logo:drop-shadow-[0_0_16px_#22d3ee80] group-aria-pressed/logo:hue-rotate-60 motion-safe:transition-all motion-safe:duration-500 motion-safe:group-aria-pressed/logo:rotate-180 motion-safe:group-hover/logo:scale-105 lg:size-40"
      />
    </button>
  );
}
