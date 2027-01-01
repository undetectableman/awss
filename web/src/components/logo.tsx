import Image from "next/image";

type LogoProps = { className?: string };

/** The official AWSS emblem, used without redrawing or modifying the artwork. */
export function Logo({ className }: LogoProps) {
  return (
    <Image
      src="/awss-logo.webp"
      width={1254}
      height={1254}
      sizes="48px"
      alt="AWSS cybersecurity shield emblem"
      className={className}
      priority
    />
  );
}
