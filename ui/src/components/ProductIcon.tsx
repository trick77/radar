// A product's logo on the dark tile, or its initial in the serif face.
import type { ProductRow } from "../api/types";
import image from "../icons/image.svg";
import moodle from "../icons/moodle.svg";
import openjdk from "../icons/openjdk.svg";
import php from "../icons/php.svg";
import springboot from "../icons/springboot.svg";
import wordpress from "../icons/wordpress.svg";

const icons: Record<string, string> = {
  image,
  moodle,
  openjdk,
  php,
  springboot,
  wordpress,
};

// By kind when the watchlist names no icon.
const kindIcons: Record<string, string> = {
  image: "image",
  jdk: "openjdk",
  "maven-boot": "springboot",
  php: "php",
  wordpress: "wordpress",
};

type IconProduct = Pick<ProductRow, "id" | "name" | "kind" | "icon">;

export function iconFor(p: IconProduct): string | undefined {
  return (
    icons[p.icon] ?? icons[kindIcons[p.kind] ?? ""] ?? icons[p.id] ?? undefined
  );
}

export function ProductIcon({
  product,
  size = "md",
}: {
  product: IconProduct;
  size?: "sm" | "md" | "lg";
}) {
  const src = iconFor(product);
  const cls = `ico ico-${size}`;
  if (src) {
    return (
      <span className={cls} aria-hidden="true">
        <img src={src} alt="" />
      </span>
    );
  }
  return (
    <span className={`${cls} ico-letter`} aria-hidden="true">
      {product.name.trim().charAt(0).toUpperCase() || "?"}
    </span>
  );
}
