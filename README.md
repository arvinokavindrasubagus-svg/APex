```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="theme-color" content="#080808">
    <title>APex — Beyond the ordinary command line</title>

    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            background: #080808;
            color: #eeeeee;
            font-family: Arial, Helvetica, sans-serif;
            line-height: 1.7;
        }

        a {
            color: inherit;
            text-decoration: none;
        }

        .container {
            max-width: 1000px;
            margin: auto;
            padding: 40px 24px;
        }

        header {
            text-align: center;
            padding: 90px 20px 65px;
            border-bottom: 1px solid #252525;
        }

        header h1 {
            font-size: clamp(55px, 10vw, 100px);
            letter-spacing: -5px;
            font-weight: 800;
        }

        header p {
            color: #888;
            font-size: 17px;
            margin-top: 12px;
        }

        .subtitle {
            color: #bbb;
            font-size: 13px;
            letter-spacing: 4px;
            margin-top: 5px;
        }

        nav {
            display: flex;
            justify-content: center;
            flex-wrap: wrap;
            gap: 25px;
            margin-top: 35px;
        }

        nav a {
            color: #999;
            font-size: 13px;
            transition: color 0.2s;
        }

        nav a:hover {
            color: white;
        }

        section {
            padding: 55px 0;
            border-bottom: 1px solid #252525;
        }

        h2 {
            font-size: 25px;
            margin-bottom: 20px;
        }

        .description {
            color: #aaa;
            max-width: 750px;
        }

        .features {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 15px;
        }

        .feature {
            background: #101010;
            border: 1px solid #282828;
            padding: 25px;
            border-radius: 8px;
            transition: border-color 0.2s;
        }

        .feature:hover {
            border-color: #777;
        }

        .feature h3 {
            font-size: 17px;
            margin-bottom: 8px;
        }

        .feature p {
            color: #999;
            font-size: 14px;
        }

        .code {
            background: #101010;
            border: 1px solid #282828;
            border-radius: 8px;
            padding: 20px;
            overflow-x: auto;
        }

        pre {
            color: #ddd;
            font-family: Consolas, monospace;
            font-size: 14px;
        }

        .download {
            display: inline-block;
            margin-top: 20px;
            padding: 12px 22px;
            border: 1px solid #777;
            border-radius: 5px;
            transition: background 0.2s;
        }

        .download:hover {
            background: #222;
        }

        .security {
            color: #999;
            font-size: 14px;
        }

        footer {
            text-align: center;
            padding: 50px 20px;
            color: #666;
            font-size: 13px;
        }

        footer strong {
            color: #ddd;
            font-size: 23px;
            display: block;
            margin-bottom: 8px;
        }

        @media (max-width: 600px) {
            .features {
                grid-template-columns: 1fr;
            }

            header {
                padding-top: 60px;
            }

            nav {
                gap: 15px;
            }
        }
    </style>
</head>

<body>

<header>
    <h1>APex</h1>
    <div class="subtitle">APex of Shells</div>

    <p>An advanced command-line environment and security toolkit.</p>

    <nav>
        <a href="#about">About</a>
        <a href="#features">Features</a>
        <a href="#installation">Installation</a>
        <a href="#commands">Commands</a>
        <a href="#security">Security</a>
    </nav>
</header>

<main class="container">

    <section id="about">
        <h2>About APex</h2>
        <p class="description">
            APex is a command-line security and penetration-testing
            toolkit designed for users who want a dedicated environment
            for security research and authorized testing.
        </p>
    </section>

    <section id="features">
        <h2>Features</h2>

        <div class="features">

            <div class="feature">
                <h3>APexShell</h3>
                <p>A dedicated command-line environment.</p>
            </div>

            <div class="feature">
                <h3>Device Auditing</h3>
                <p>Inspect and assess connected devices.</p>
            </div>

            <div class="feature">
                <h3>Pentesting</h3>
                <p>Explicitly made for pentesting applications or operating systems.</p>
            </div>

        </div>
    </section>

    <section id="installation">
        <h2>Installation</h2>

        <p class="description">
            Install APex through Windows Package Manager
            or download an available release from GitHub.
        </p>

        <div class="code" style="margin-top: 20px;">
            <pre>winget install Publisher.APex</pre>
        </div>

        <a class="download"
           href="https://github.com/USERNAME/REPOSITORY/releases">
            View Releases
        </a>
    </section>

    <section id="commands">
        <h2>Commands</h2>

        <div class="code">
            <pre>APex --help
APex --version</pre>
        </div>

        <p class="description" style="margin-top: 15px;">
            Explore the built-in help system for available commands.
        </p>
    </section>

    <section id="security">
        <h2>Security & Responsible Usage</h2>

        <p class="security">
            APex is intended for authorized security testing,
            education, and legitimate research.
            Only test systems you own or have explicit permission
            to assess. Users are responsible for complying with
            applicable laws and regulations.
        </p>
    </section>

    <section id="contributing">
        <h2>Contributing</h2>
        <p class="description">
            Contributions, suggestions, and bug reports are welcome.
            Open an issue to discuss improvements.
        </p>
    </section>

</main>

<footer>
    <strong>APex</strong>
    Beyond the ordinary command line.
    <br><br>
    All rights reserved to their respective owners.
</footer>

</body>
</html>
```
