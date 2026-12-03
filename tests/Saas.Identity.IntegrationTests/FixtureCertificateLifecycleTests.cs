namespace Saas.Identity.IntegrationTests;

public sealed class FixtureCertificateLifecycleTests
{
    [Fact]
    public async Task DisposingOneFixture_DoesNotDeleteCertificatesOfOtherFixtures_AndCleansOwnPrivateKeys()
    {
        var multi1 = new MultiPostgresFixture();
        var multi2 = new MultiPostgresFixture();
        var rs256 = new Rs256PostgresFixture();

        var dir1 = Path.GetDirectoryName(multi1.GrpcServerKeyPath)!;
        var dir2 = Path.GetDirectoryName(multi2.GrpcServerKeyPath)!;
        var dirRs = Path.GetDirectoryName(rs256.GrpcServerKeyPath)!;

        Assert.NotEqual(dir1, dir2);
        Assert.NotEqual(dir1, dirRs);
        Assert.NotEqual(dir2, dirRs);

        Assert.True(File.Exists(multi1.GrpcCaCertPath));
        Assert.True(File.Exists(multi1.GrpcServerCertPath));
        Assert.True(File.Exists(multi1.GrpcServerKeyPath));
        Assert.True(File.Exists(multi2.GrpcCaCertPath));
        Assert.True(File.Exists(multi2.GrpcServerCertPath));
        Assert.True(File.Exists(multi2.GrpcServerKeyPath));
        Assert.True(File.Exists(rs256.GrpcCaCertPath));
        Assert.True(File.Exists(rs256.GrpcServerCertPath));
        Assert.True(File.Exists(rs256.GrpcServerKeyPath));

        await multi1.DisposeAsync();

        // El primer fixture elimina exclusivamente sus propios archivos.
        Assert.False(Directory.Exists(dir1));
        Assert.False(File.Exists(multi1.GrpcServerKeyPath));

        // Los demas fixtures conservan sus certificados y llaves privadas intactos.
        Assert.True(File.Exists(multi2.GrpcCaCertPath));
        Assert.True(File.Exists(multi2.GrpcServerCertPath));
        Assert.True(File.Exists(multi2.GrpcServerKeyPath));
        Assert.True(File.Exists(rs256.GrpcCaCertPath));
        Assert.True(File.Exists(rs256.GrpcServerCertPath));
        Assert.True(File.Exists(rs256.GrpcServerKeyPath));

        await multi2.DisposeAsync();
        await rs256.DisposeAsync();

        // Ningun archivo temporal de llave privada queda abandonado tras la disposicion.
        Assert.False(Directory.Exists(dir2));
        Assert.False(Directory.Exists(dirRs));
    }
}
