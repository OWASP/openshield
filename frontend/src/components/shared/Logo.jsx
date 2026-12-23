
// The OWASP OpenShield mark, the same file as the browser tab icon.
// Usage:
//   <Logo />                       icon mark only, 32px
//   <Logo size={40} />             icon mark only, 40px
//   <Logo showWordmark />           icon + "OpenShield" wordmark, default size
//   <Logo size={28} showWordmark /> smaller icon + wordmark
function Mark({ size = 32, className = '', alt = 'OpenShield' }) {
  return <img src={`${import.meta.env.BASE_URL}favicon.svg`} width={size} height={size} alt={alt} className={className} />;
}

export default function Logo({ size = 32, showWordmark = false, className = '' }) {
  if (!showWordmark) return <Mark size={size} className={className} />;

  return (
    <div className={`flex items-center gap-2.5 ${className}`}>
      <Mark size={size} alt="" />
      <span
        className="font-bold text-text-primary dark:text-text-dark-primary leading-none tracking-tight"
        style={{ fontSize: Math.round(size * 0.56) }}
      >
        OpenShield
      </span>
    </div>
  );
}
