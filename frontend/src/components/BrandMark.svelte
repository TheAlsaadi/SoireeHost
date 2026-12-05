<script lang="ts">
  // The SoiréeHost mark, drawn from build/brand/src and copied here by
  // go run ./build/brand (do not edit the copies). Decorative: the product
  // name is always written next to it.
  import mark24 from "../assets/brand/mark-24.svg";
  import mark32 from "../assets/brand/mark-32.svg";

  let { size }: { size: 24 | 48 } = $props();
</script>

<img class="brand-mark" src={size === 24 ? mark24 : mark32} width={size} height={size} alt="" />
