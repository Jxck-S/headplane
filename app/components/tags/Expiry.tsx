import Chip from "../chip";
import Tooltip from "../tooltip";

export interface ExpiryTagProps {
  variant: "expired" | "no-expiry";
  expiry?: string;
}

export function ExpiryTag({ variant, expiry }: ExpiryTagProps) {
  const formatter = new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });

  return (
    <Tooltip
      content={
        variant === "expired" ? (
          <>
            This node is expired and will not be able to connect to the network. Re-authenticate
            with Tailscale on the node to re-enable it.
          </>
        ) : (
          <>This node has key expiry disabled and will never need to re-authenticate.</>
        )
      }
    >
      <Chip
        text={
          variant === "expired" ? `Expired ${formatter.format(new Date(expiry!))}` : "No expiry"
        }
        className="bg-mist-200 text-mist-800 dark:bg-mist-800 dark:text-mist-200"
      />
    </Tooltip>
  );
}
