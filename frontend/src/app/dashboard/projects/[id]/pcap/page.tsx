import PcapPanel from "@/components/PcapPanel";

interface Props {
  params: Promise<{ id: string }>;
}

export default async function PcapPage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  return (
    <div>
      <PcapPanel projectId={params.id} />
    </div>
  );
}
