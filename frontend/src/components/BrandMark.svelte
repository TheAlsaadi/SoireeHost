<script lang="ts">
  // The SoiréeHost mark, drawn from build/brand/src and copied here by
  // go run ./build/brand (do not edit the copy). It is the full drawing at
  // every size, the same as the taskbar icon. Decorative: the product name
  // is always written next to it.
  import mark from "../assets/brand/mark.svg";

  let { size }: { size: 24 | 48 } = $props();
</script>

<img class="brand-mark" src={mark} width={size} height={size} alt="" />
