import AcceptInvitePage from "@/components/invite/AcceptInvitePage";

interface Props {
  params: Promise<{ token: string }>;
}

export default async function InvitePage({ params: promisedParams }: Props) {
  const params=await promisedParams;
  return <AcceptInvitePage token={params.token} />;
}
