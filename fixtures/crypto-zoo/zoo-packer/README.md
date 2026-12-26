# zoo-packer -> MINIMAL

A minimal packer (DESIGN §10 #4 b). `assets/classes2.dex.enc` is the largest DEX file of the zoo-java debug app, encrypted
with AES-CTR during the build. `zoo.stub.StubFactory` decrypts it in memory and loads it with `InMemoryDexClassLoader`.
The manifest names `zoo.MainActivity`, which is only in the encrypted file.

The key is a fixed test value in the stub, so the scanner must report it. The app was never run on a device.
