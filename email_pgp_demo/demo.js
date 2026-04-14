import * as openpgp from 'openpgp';

async function generateUser(name, email, passphrase) {
  const { privateKey, publicKey, revocationCertificate } = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519',
    userIDs: [{ name, email }],
    passphrase,
    format: 'armored'
  });

  return { name, email, passphrase, privateKey, publicKey, revocationCertificate };
}

async function main() {
  console.log('=== OpenPGP криптиране и декриптиране на e-mail ===\n');

  const alice = await generateUser('Alice Sender', 'alice@example.com', 'alice-pass');
  const bob = await generateUser('Bob Receiver', 'bob@example.com', 'bob-pass');

  console.log('1) Генерирани са два ключови чифта:');
  console.log(`   - ${alice.name} <${alice.email}>`);
  console.log(`   - ${bob.name} <${bob.email}>\n`);

  const email = {
    from: `${alice.name} <${alice.email}>`,
    to: `${bob.name} <${bob.email}>`,
    subject: 'Защитено e-mail съобщение',   
      body: `Здравей, Боб!\n\nТова е примерно e-mail съобщение, защитено с OpenPGP.\nТо е:\n
    - криптирано с публичния ключ на получателя;\n\nПоздрави,\nАлис`
  };

  const rawEmailText = [
    `From: ${email.from}`,
    `To: ${email.to}`,
    `Subject: ${email.subject}`,
    'Content-Type: text/plain; charset="utf-8"',
    '',
    email.body
  ].join('\n');

  console.log('2) Оригинално съобщение:');
  console.log('----------------------------------------');
  console.log(rawEmailText);
  console.log('----------------------------------------\n');

  const alicePrivateKey = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: alice.privateKey }),
    passphrase: alice.passphrase
  });

  const bobPublicKey = await openpgp.readKey({ armoredKey: bob.publicKey });

  const encrypted = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: rawEmailText,
  format: 'utf8' }),
    encryptionKeys: bobPublicKey,
    signingKeys: alicePrivateKey,
    format: 'armored'
  });

  console.log('3) Криптирано PGP съобщение (armored):');
  console.log('----------------------------------------');
  console.log(encrypted);
  console.log('----------------------------------------\n');

  const bobPrivateKey = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: bob.privateKey }),
    passphrase: bob.passphrase
  });

  const alicePublicKey = await openpgp.readKey({ armoredKey: alice.publicKey });

  const message = await openpgp.readMessage({ armoredMessage: encrypted });
  const decrypted = await openpgp.decrypt({
    message,
    verificationKeys: alicePublicKey,
    decryptionKeys: bobPrivateKey,
    format: 'utf8'
  });

  const signature = decrypted.signatures[0];
  let signatureStatus = 'НЕУСПЕШНА';
  try {
    await signature.verified;
    signatureStatus = 'УСПЕШНА';
  } catch (err) {       
    signatureStatus = `НЕУСПЕШНА (${err.message})`;
  }

  console.log('4) Декриптирано съобщение:');
  console.log('----------------------------------------');
  console.log(decrypted.data);
  console.log('----------------------------------------\n');

  console.log(`5) Проверка на подписа: ${signatureStatus}`);
    console.log('6) Извод: само Боб може да декриптира, а Боб може да провери, че 
  съобщението е от Алис и не е променяно.');
}

main().catch((err) => {
  console.error('Грешка при демото:', err);
  process.exit(1);
});
