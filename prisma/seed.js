import { PrismaClient } from "@prisma/client";
import { faker } from "@faker-js/faker";
import bcrypt from "bcryptjs";

const prisma = new PrismaClient();

async function main() {
  const email = "test@erino.io";
  const password = await bcrypt.hash("Test@1234", 10);
  const user = await prisma.user.upsert({
    where: { email },
    update: {},
    create: { email, password }
  });

  const sources = ["website","facebook_ads","google_ads","referral","events","other"];
  const statuses = ["new","contacted","qualified","lost","won"];

  const leads = Array.from({ length: 150 }).map(() => ({
    first_name: faker.person.firstName(),
    last_name: faker.person.lastName(),
    email: faker.internet.email().toLowerCase(),
    phone: faker.phone.number(),
    company: faker.company.name(),
    city: faker.location.city(),
    state: faker.location.state(),
    source: faker.helpers.arrayElement(sources),
    status: faker.helpers.arrayElement(statuses),
    score: faker.number.int({ min: 0, max: 100 }),
    lead_value: Number(faker.finance.amount({ min: 100, max: 100000 })),
    last_activity_at: faker.date.recent({ days: 120 }),
    is_qualified: faker.datatype.boolean(),
    ownerId: user.id
  }));

  await prisma.lead.createMany({ data: leads, skipDuplicates: true });
  console.log("Seed complete:", leads.length, "leads. User:", email, "Password: Test@1234");
}

main().catch((e)=>{ console.error(e); process.exit(1); }).finally(async ()=>{ await prisma.$disconnect(); });